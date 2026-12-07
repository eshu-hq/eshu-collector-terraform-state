// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestSensitiveAttributesAndSecretBearingTypesSuppressAnchors proves Terraform
// state sensitive_attributes paths (top-level, nested, root [], malformed) and
// secret-bearing resource types never emit plaintext attributes or anchors.
func TestSensitiveAttributesAndSecretBearingTypesSuppressAnchors(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version": "1.0",
		"terraform_version": "1.9.8",
		"serial": 42,
		"lineage": "lin-12307-sensitive",
		"resources": [
			{
				"mode": "managed",
				"type": "aws_secretsmanager_secret_version",
				"name": "db",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCd",
						"id": "secret-id-1",
						"name": "prod-db-secret",
						"secret_string": "super-secret-db-creds"
					},
					"sensitive_attributes": [
						[{"type": "get_attr", "value": "secret_string"}]
					]
				}]
			},
			{
				"mode": "managed",
				"type": "tls_private_key",
				"name": "ssh",
				"provider": "provider[\"registry.terraform.io/hashicorp/tls\"]",
				"instances": [{
					"attributes": {
						"id": "tls-key-id",
						"name": "ssh-key"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group",
				"name": "sensitive_marked",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/sens/999",
						"id": "tg-sens-999",
						"name": "sensitive-tg-name",
						"port": 8443
					},
					"sensitive_attributes": [
						[{"type": "get_attr", "value": "arn"}],
						[{"type": "get_attr", "value": "port"}]
					]
				}]
			},
			{
				"mode": "managed",
				"type": "aws_opensearch_domain",
				"name": "nested_sensitive",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:es:us-east-1:123456789012:domain/sens-es",
						"domain_name": "sens-es",
						"advanced_security_options": [{
							"enabled": true,
							"anonymous_auth_enabled": false
						}]
					},
					"sensitive_attributes": [
						[
							{"type": "get_attr", "value": "advanced_security_options"},
							{"type": "index", "value": {"value": 0, "type": "number"}},
							{"type": "get_attr", "value": "enabled"}
						]
					]
				}]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group",
				"name": "root_sensitive",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/root/000",
						"id": "root-sens-id",
						"name": "root-sens-name",
						"tags": {"env": "secret-env"}
					},
					"sensitive_attributes": [[]]
				}]
			},
			{
				"mode": "managed",
				"type": "aws_lb_target_group",
				"name": "malformed_sensitive",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/bad/000",
						"id": "bad-sens-id"
					},
					"sensitive_attributes": {"unexpected": true}
				}]
			},
			{
				"mode": "data",
				"type": "terraform_remote_state",
				"name": "network",
				"provider": "provider[\"terraform.io/builtin/terraform\"]",
				"instances": [{
					"attributes": {
						"id": "remote-net-1",
						"backend": "s3",
						"config": {"bucket": "state-bucket", "access_key": "AKIASECRET"},
						"outputs": {"vpc_id": "vpc-123", "db_password": "remote-secret-password"},
						"workspace": "prod"
					}
				}]
			},
			{
				"mode": "data",
				"type": "aws_autoscaling_group",
				"name": "mode_isolated",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "",
						"id": "asg-data-1",
						"name": null,
						"desired_capacity": 9
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/sens/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, secret := range []string{
		"super-secret-db-creds",
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/sens/999",
		"root-sens-id",
		"root-sens-name",
		"bad-sens-id",
		"remote-secret-password",
		"AKIASECRET",
	} {
		if strings.Contains(string(rawAll), secret) {
			t.Fatalf("emitted facts leaked sensitive value %q: %s", secret, rawAll)
		}
	}

	byAddr := map[string]*sdk.Fact{}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind == FactKindStateResource {
			byAddr[fact.Payload["address"].(string)] = fact
		}
		if fact.Kind == FactKindStateTagObservation && fact.Payload["resource_address"] == "aws_lb_target_group.root_sensitive" {
			t.Fatalf("root-sensitive resource leaked tag observation: %#v", fact.Payload)
		}
	}

	for _, addr := range []string{
		"aws_secretsmanager_secret_version.db",
		"tls_private_key.ssh",
		"aws_lb_target_group.root_sensitive",
		"aws_lb_target_group.malformed_sensitive",
	} {
		f := byAddr[addr]
		if f == nil {
			t.Fatalf("missing %s", addr)
		}
		if len(anchorKindsOf(f)) != 0 {
			t.Fatalf("%s emitted correlation_anchors = %v, want empty", addr, anchorKindsOf(f))
		}
	}

	tg := byAddr["aws_lb_target_group.sensitive_marked"]
	tgAttrs := tg.Payload["attributes"].(map[string]any)
	if _, hasARN := tgAttrs["arn"]; hasARN {
		t.Fatalf("sensitive_attributes-marked arn remained in attributes: %#v", tgAttrs)
	}
	if _, hasPort := tgAttrs["port"]; hasPort {
		t.Fatalf("sensitive_attributes-marked port remained in attributes: %#v", tgAttrs)
	}
	tgAnchors := anchorKindsOf(tg)
	if tgAnchors["arn"] != "" || tgAnchors["id"] == "" || tgAnchors["name"] == "" {
		t.Fatalf("unexpected sensitive_marked anchors: %v", tgAnchors)
	}

	nestedOS := byAddr["aws_opensearch_domain.nested_sensitive"]
	nestedFGAC := nestedOS.Payload["attributes"].(map[string]any)["advanced_security_options"].([]any)[0].(map[string]any)
	if _, hasEnabled := nestedFGAC["enabled"]; hasEnabled {
		t.Fatalf("nested sensitive_attributes-marked enabled remained: %#v", nestedFGAC)
	}
	if nestedFGAC["anonymous_auth_enabled"] != false {
		t.Fatalf("non-sensitive sibling anonymous_auth_enabled missing: %#v", nestedFGAC)
	}

	remote := byAddr["data.terraform_remote_state.network"]
	if remote.Payload["mode"] != "data" || remote.Payload["type"] != "terraform_remote_state" {
		t.Fatalf("remote state mode/type = (%v, %v)", remote.Payload["mode"], remote.Payload["type"])
	}
	if anchorKindsOf(remote)["id"] == "" {
		t.Fatalf("data.terraform_remote_state missing id anchor: %v", anchorKindsOf(remote))
	}

	dataASG := byAddr["data.aws_autoscaling_group.mode_isolated"]
	dataASGAttrs := dataASG.Payload["attributes"].(map[string]any)
	if !IsRedactedValue(dataASGAttrs["desired_capacity"]) {
		t.Fatalf("data.aws_autoscaling_group.desired_capacity = %#v, want redacted", dataASGAttrs["desired_capacity"])
	}
	dataASGAnchors := anchorKindsOf(dataASG)
	if len(dataASGAnchors) != 1 || dataASGAnchors["id"] == "" {
		t.Fatalf("data.aws_autoscaling_group anchors = %v, want only non-empty id", dataASGAnchors)
	}
}

// TestSchemaDirStillProtectsLaunchTemplateAndRemoteState proves an operator
// schema bundle cannot reopen aws_launch_template.user_data or
// data.terraform_remote_state.outputs, while schema-covered account_id/region
// emit correlation_anchors when non-sensitive and data_source_schemas stay mode-scoped.
func TestSchemaDirStillProtectsLaunchTemplateAndRemoteState(t *testing.T) {
	schemaDir := t.TempDir()
	bundle := `{
		"provider_schemas": {
			"registry.terraform.io/hashicorp/aws": {
				"resource_schemas": {
					"aws_launch_template": {
						"block": {
							"attributes": {
								"arn": {},
								"id": {},
								"name": {},
								"account_id": {},
								"region": {},
								"user_data": {}
							}
						}
					}
				},
				"data_source_schemas": {
					"terraform_remote_state": {
						"block": {
							"attributes": {
								"id": {},
								"outputs": {},
								"config": {}
							}
						}
					},
					"aws_caller_identity": {
						"block": {
							"attributes": {
								"account_id": {},
								"arn": {},
								"id": {}
							}
						}
					}
				}
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(schemaDir, "aws.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", schemaDir)

	state := `{
		"serial": 44,
		"lineage": "lin-schema-12307",
		"resources": [
			{
				"mode": "managed",
				"type": "aws_launch_template",
				"name": "lt",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:ec2:us-east-1:123456789012:launch-template/lt-9",
						"id": "lt-9",
						"name": "lt-nine",
						"account_id": "123456789012",
						"region": "us-east-1",
						"user_data": "super-secret-schema-dir-userdata"
					}
				}]
			},
			{
				"mode": "data",
				"type": "terraform_remote_state",
				"name": "core",
				"instances": [{
					"attributes": {
						"id": "core-1",
						"outputs": {"token": "super-secret-remote-token"},
						"config": {"token": "super-secret-backend-token"}
					}
				}]
			},
			{
				"mode": "data",
				"type": "aws_caller_identity",
				"name": "current",
				"instances": [{
					"attributes": {
						"account_id": "123456789012",
						"arn": "arn:aws:iam::123456789012:root",
						"id": "123456789012"
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/schema-dir/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, secret := range []string{"super-secret-schema-dir-userdata", "super-secret-remote-token", "super-secret-backend-token"} {
		if strings.Contains(string(rawAll), secret) {
			t.Fatalf("schema-dir path leaked secret %q: %s", secret, rawAll)
		}
	}

	var sawLT, sawCaller bool
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind != FactKindStateResource {
			continue
		}
		switch fact.Payload["address"] {
		case "aws_launch_template.lt":
			sawLT = true
			anchors := anchorKindsOf(fact)
			for _, k := range []string{"arn", "id", "name", "account_id", "region"} {
				if anchors[k] == "" {
					t.Fatalf("schema-covered aws_launch_template missing %q anchor: %v", k, anchors)
				}
			}
		case "data.aws_caller_identity.current":
			sawCaller = true
			anchors := anchorKindsOf(fact)
			for _, k := range []string{"account_id", "arn", "id"} {
				if anchors[k] == "" {
					t.Fatalf("schema-covered data.aws_caller_identity missing %q anchor: %v", k, anchors)
				}
			}
		}
	}
	if !sawLT || !sawCaller {
		t.Fatalf("missing expected facts sawLT=%v sawCaller=%v", sawLT, sawCaller)
	}
}
