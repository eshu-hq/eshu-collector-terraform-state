// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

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

// TestCollectRedactsBatchJobDefinitionContainerPropertiesSecrets proves
// aws_batch_job_definition.container_properties (which can carry plaintext
// environment secrets) never emits raw under either the default resolver or an
// operator-supplied ESHU_TERRAFORM_SCHEMA_DIR bundle.
func TestCollectRedactsBatchJobDefinitionContainerPropertiesSecrets(t *testing.T) {
	state := `{
		"format_version": "1.0",
		"terraform_version": "1.8.0",
		"serial": 6,
		"lineage": "lin-batch-secret",
		"resources": [{
			"mode": "managed",
			"type": "aws_batch_job_definition",
			"name": "worker",
			"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances": [{
				"attributes": {
					"arn": "arn:aws:batch:us-east-1:123456789012:job-definition/worker:1",
					"name": "worker",
					"container_properties": "{\"image\":\"123456789012.dkr.ecr.us-east-1.amazonaws.com/worker:v1\",\"environment\":[{\"name\":\"BATCH_DB_PASS\",\"value\":\"batch-secret-999\"}]}"
				}
			}]
		}]
	}`

	schemaDir := t.TempDir()
	bundle := `{"provider_schemas":{"registry.terraform.io/hashicorp/aws":{"resource_schemas":{"aws_batch_job_definition":{"block":{"attributes":{"arn":{},"name":{},"container_properties":{}}}}}}}}`
	if err := os.WriteFile(filepath.Join(schemaDir, "aws.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile(aws.json) error = %v", err)
	}

	for _, tc := range []struct {
		name      string
		schemaDir string
	}{
		{name: "default_resolver", schemaDir: ""},
		{name: "schema_dir_resolver", schemaDir: schemaDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", tc.schemaDir)
			result, err := Collect(liveTestClaim(), strings.NewReader(state), CollectOptions{
				ObservedAt:  time.Now().UTC(),
				SourceURI:   "s3://b/batch.tfstate",
				BackendKind: BackendS3,
				Locator:     "s3://b/batch.tfstate",
			})
			if err != nil {
				t.Fatalf("Collect() error = %v", err)
			}
			assertHostAccepts(t, result)

			raw, err := json.Marshal(result.Facts)
			if err != nil {
				t.Fatalf("json.Marshal(result.Facts) error = %v", err)
			}
			if strings.Contains(string(raw), "batch-secret-999") {
				t.Fatalf("batch container_properties leaked plaintext secret: %s", raw)
			}

			var jobResource *sdk.Fact
			for i := range result.Facts {
				if result.Facts[i].Kind == FactKindStateResource {
					jobResource = &result.Facts[i]
					break
				}
			}
			if jobResource == nil {
				t.Fatal("missing terraform_state_resource fact")
			}
			attrs, ok := jobResource.Payload["attributes"].(map[string]any)
			if !ok {
				t.Fatalf("resource attributes = %#v, want map", jobResource.Payload["attributes"])
			}
			if val, present := attrs["container_properties"]; present && !IsRedactedValue(val) {
				t.Fatalf("attributes[container_properties] = %#v, want omitted or redaction marker", val)
			}
			foundRedaction := false
			for _, r := range jobResource.Redactions {
				if r.Field == "attributes.container_properties" && r.Reason == ReasonKnownSensitiveKey {
					foundRedaction = true
					break
				}
			}
			if !foundRedaction {
				t.Fatalf("expected container_properties in fact.Redactions, got %+v", jobResource.Redactions)
			}
			if attrs["arn"] != "arn:aws:batch:us-east-1:123456789012:job-definition/worker:1" {
				t.Fatalf("attributes[arn] = %#v, want preserved join key", attrs["arn"])
			}
		})
	}
}

// TestCollectSchemaDirRedactsProviderSensitiveAttributes proves provider schema
// bundles carrying "sensitive": true on top-level attributes, nested_type
// attributes, or block_types never emit raw secrets even for innocuous names.
func TestCollectSchemaDirRedactsProviderSensitiveAttributes(t *testing.T) {
	schemaDir := t.TempDir()
	bundle := `{
		"provider_schemas": {
			"registry.terraform.io/hashicorp/aws": {
				"resource_schemas": {
					"aws_api_gateway_api_key": {
						"block": {
							"attributes": {
								"arn": {"type": "string"},
								"name": {"type": "string"},
								"value": {"type": "string", "sensitive": true},
								"nested_meta": {
									"nested_type": {
										"attributes": {
											"inner_blob": {"type": "string", "sensitive": true}
										}
									}
								}
							},
							"block_types": {
								"delivery_config": {
									"block": {
										"attributes": {
											"header_val": {"type": "string", "sensitive": true}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(schemaDir, "aws-sensitive.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile(aws-sensitive.json) error = %v", err)
	}
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", schemaDir)

	state := `{
		"format_version": "1.0",
		"terraform_version": "1.8.0",
		"serial": 7,
		"lineage": "lin-provider-sensitive",
		"resources": [{
			"mode": "managed",
			"type": "aws_api_gateway_api_key",
			"name": "partner",
			"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances": [{
				"attributes": {
					"arn": "arn:aws:apigateway:us-east-1::/apikeys/abc123",
					"name": "partner-key",
					"value": "ak-live-SECRET-98765",
					"nested_meta": {"inner_blob": "nested-SECRET-43210"},
					"delivery_config": [{"header_val": "block-SECRET-55555"}]
				}
			}]
		}]
	}`

	result, err := Collect(liveTestClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:  time.Now().UTC(),
		SourceURI:   "s3://b/apigw.tfstate",
		BackendKind: BackendS3,
		Locator:     "s3://b/apigw.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, result)

	raw, err := json.Marshal(result.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(result.Facts) error = %v", err)
	}
	for _, secret := range []string{"ak-live-SECRET-98765", "nested-SECRET-43210", "block-SECRET-55555"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("provider sensitive attribute leaked secret %q: %s", secret, raw)
		}
	}

	var apiKeyResource *sdk.Fact
	for i := range result.Facts {
		if result.Facts[i].Kind == FactKindStateResource {
			apiKeyResource = &result.Facts[i]
			break
		}
	}
	if apiKeyResource == nil {
		t.Fatal("missing terraform_state_resource fact")
	}
	attrs, ok := apiKeyResource.Payload["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("resource attributes = %#v, want map", apiKeyResource.Payload["attributes"])
	}
	if attrs["arn"] != "arn:aws:apigateway:us-east-1::/apikeys/abc123" {
		t.Fatalf("attributes[arn] = %#v, want preserved non-sensitive ARN", attrs["arn"])
	}
	if attrs["name"] != "partner-key" {
		t.Fatalf("attributes[name] = %#v, want preserved non-sensitive name", attrs["name"])
	}
	for _, sensitiveKey := range []string{"value", "nested_meta", "delivery_config"} {
		if val, present := attrs[sensitiveKey]; present && !IsRedactedValue(val) {
			t.Fatalf("attributes[%s] = %#v, want omitted or redaction marker", sensitiveKey, val)
		}
	}
}

// TestDefaultRedactionKeyUsesEphemeralCSPRNGWhenUnset proves an unset
// ESHU_TFSTATE_REDACTION_KEY reads fresh 32-byte material from the CSPRNG
// reader per process rather than returning any fixed constant.
func TestDefaultRedactionKeyUsesEphemeralCSPRNGWhenUnset(t *testing.T) {
	t.Setenv("ESHU_TFSTATE_REDACTION_KEY", "")
	if !IsDefaultRedactionKeyEphemeral() {
		t.Fatal("IsDefaultRedactionKeyEphemeral() = false when env unset, want true")
	}

	origReader := ephemeralKeyRandReader
	t.Cleanup(func() {
		ephemeralKeyMu.Lock()
		ephemeralKeyRandReader = origReader
		ephemeralKeyMaterial = nil
		ephemeralKeyMu.Unlock()
	})

	// Prove two fresh generations from crypto/rand produce distinct 32-byte keys.
	ephemeralKeyMu.Lock()
	ephemeralKeyMaterial = nil
	ephemeralKeyMu.Unlock()
	keyA := DefaultRedactionKey()
	keyB := DefaultRedactionKey()
	if len(keyA.material) != 32 {
		t.Fatalf("len(ephemeral key) = %d, want 32", len(keyA.material))
	}
	if !bytes.Equal(keyA.material, keyB.material) {
		t.Fatal("DefaultRedactionKey() should stay stable within a single process")
	}

	ephemeralKeyMu.Lock()
	ephemeralKeyMaterial = nil
	ephemeralKeyMu.Unlock()
	keyNextProcess := DefaultRedactionKey()
	if len(keyNextProcess.material) != 32 {
		t.Fatalf("len(second ephemeral key) = %d, want 32", len(keyNextProcess.material))
	}
	if bytes.Equal(keyA.material, keyNextProcess.material) {
		t.Fatal("two fresh ephemeral CSPRNG generations returned identical bytes")
	}

	// Prove DefaultRedactionKey consumes ephemeralKeyRandReader (fails if
	// replaced with any hard-coded 32-byte literal).
	sentinelEntropy := bytes.Repeat([]byte{0x5a, 0xa5}, 16)
	ephemeralKeyMu.Lock()
	ephemeralKeyRandReader = bytes.NewReader(sentinelEntropy)
	ephemeralKeyMaterial = nil
	ephemeralKeyMu.Unlock()
	injected := DefaultRedactionKey()
	if !bytes.Equal(injected.material, sentinelEntropy) {
		t.Fatalf("DefaultRedactionKey() did not consume CSPRNG reader: got %x, want %x", injected.material, sentinelEntropy)
	}

	for _, forbidden := range []string{
		"eshu-terraform-state-default-redaction-key",
		"0123456789abcdef0123456789abcdef",
	} {
		if string(keyA.material) == forbidden || string(keyNextProcess.material) == forbidden {
			t.Fatalf("DefaultRedactionKey() matched forbidden constant %q", forbidden)
		}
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
