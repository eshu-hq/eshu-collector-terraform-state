// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestCollectEmbeddedSchemasDropNineSecretCarriersAndGateNonAllowlistedEmission
// proves default embedded mode keeps state attribute emission strictly
// drift-allowlist-gated (matching origin/main's fail-closed emission posture):
// all 9 non-sensitive-marked provider secret carriers are 100% absent from
// emitted terraform_state_resource.attributes, and other non-allowlisted
// composites/scalars never emit raw.
func TestCollectEmbeddedSchemasDropNineSecretCarriersAndGateNonAllowlistedEmission(t *testing.T) {
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", "")

	resolver, err := defaultSchemaResolver()
	if err != nil {
		t.Fatalf("defaultSchemaResolver() error = %v", err)
	}
	pathFilter, ok := resolver.(SchemaAttributePathFilter)
	if !ok {
		t.Fatalf("defaultSchemaResolver() does not implement SchemaAttributePathFilter: %T", resolver)
	}
	rtReporter, ok := resolver.(SchemaResourceTypeReporter)
	if !ok {
		t.Fatalf("defaultSchemaResolver() does not implement SchemaResourceTypeReporter: %T", resolver)
	}
	for _, rt := range []string{
		"helm_release",
		"google_compute_instance",
		"aws_codebuild_project",
		"kubernetes_config_map",
		"aws_launch_configuration",
		"aws_sfn_state_machine",
		"aws_elastic_beanstalk_environment",
		"azurerm_linux_virtual_machine",
	} {
		if !pathFilter.HasAllowedPaths(rt) {
			t.Errorf("HasAllowedPaths(%q) = false in default embedded mode, want true", rt)
		}
		if !rtReporter.HasResourceType(rt) {
			t.Errorf("HasResourceType(%q) = false in default embedded mode, want true", rt)
		}
	}

	state := `{
		"version": 4,
		"terraform_version": "1.11.0",
		"serial": 22,
		"lineage": "lin-nine-carriers",
		"resources": [
			{
				"mode": "managed",
				"type": "helm_release",
				"name": "app",
				"provider": "provider[\"registry.terraform.io/hashicorp/helm\"]",
				"instances": [{
					"attributes": {
						"id": "helm-app",
						"name": "app",
						"chart": "chart-nonallowlisted-raw",
						"set": [{"name": "env", "value": "helm-set-nonallowlisted-raw"}],
						"values": ["db:\n  password: helm-secret-values-111"]
					}
				}]
			},
			{
				"mode": "managed",
				"type": "google_compute_instance",
				"name": "vm",
				"provider": "provider[\"registry.terraform.io/hashicorp/google\"]",
				"instances": [{
					"attributes": {
						"id": "projects/p/zones/us-central1-a/instances/vm",
						"name": "vm",
						"machine_type": "e2-medium-nonallowlisted-raw",
						"metadata": {"ssh-keys": "admin:ssh-ed25519 gcp-ssh-secret-222"},
						"metadata_startup_script": "#!/bin/sh\nexport API_KEY=gcp-startup-secret-333"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "aws_codebuild_project",
				"name": "ci",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:codebuild:us-east-1:123456789012:project/ci",
						"id": "ci",
						"name": "ci",
						"environment": [{
							"compute_type": "BUILD_GENERAL1_SMALL",
							"environment_variable": [{
								"name": "DB_PASSWORD",
								"type": "PLAINTEXT",
								"value": "codebuild-plaintext-secret-444"
							}]
						}]
					}
				}]
			},
			{
				"mode": "managed",
				"type": "kubernetes_config_map",
				"name": "cfg",
				"provider": "provider[\"registry.terraform.io/hashicorp/kubernetes\"]",
				"instances": [{
					"attributes": {
						"id": "default/cfg",
						"data": {"app.env": "SECRET_KEY=k8s-cm-secret-555"}
					}
				}]
			},
			{
				"mode": "managed",
				"type": "aws_launch_configuration",
				"name": "lc",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:autoscaling:us-east-1:123456789012:launchConfiguration:1:launchConfigurationName/lc",
						"id": "lc",
						"name": "lc",
						"user_data": "#!/bin/bash\nexport TOKEN=lc-userdata-secret-666"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "aws_sfn_state_machine",
				"name": "flow",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:states:us-east-1:123456789012:stateMachine:flow",
						"id": "arn:aws:states:us-east-1:123456789012:stateMachine:flow",
						"name": "flow",
						"definition": "{\"Comment\":\"sfn-definition-secret-777\"}"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "aws_elastic_beanstalk_environment",
				"name": "env",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:elasticbeanstalk:us-east-1:123456789012:environment/app/env",
						"id": "e-1234567890",
						"name": "env",
						"setting": [{
							"namespace": "aws:elasticbeanstalk:application:environment",
							"name": "SECRET_TOKEN",
							"value": "eb-setting-secret-888"
						}]
					}
				}]
			},
			{
				"mode": "managed",
				"type": "azurerm_linux_virtual_machine",
				"name": "linux",
				"provider": "provider[\"registry.terraform.io/hashicorp/azurerm\"]",
				"instances": [{
					"attributes": {
						"id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/linux",
						"name": "linux",
						"user_data": "YXp1cmUtdXNlcmRhdGEtc2VjcmV0LTk5OQ=="
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:  testObservedAt(),
		SourceURI:   "s3://state-bucket/nine-carriers/terraform.tfstate",
		BackendKind: BackendS3,
		Locator:     "s3://state-bucket/nine-carriers/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	raw, err := json.Marshal(res.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(Facts) error = %v", err)
	}
	for _, forbidden := range []string{
		"helm-secret-values-111",
		"helm-set-nonallowlisted-raw",
		"chart-nonallowlisted-raw",
		"gcp-ssh-secret-222",
		"gcp-startup-secret-333",
		"e2-medium-nonallowlisted-raw",
		"codebuild-plaintext-secret-444",
		"k8s-cm-secret-555",
		"lc-userdata-secret-666",
		"sfn-definition-secret-777",
		"eb-setting-secret-888",
		"YXp1cmUtdXNlcmRhdGEtc2VjcmV0LTk5OQ==",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("emitted facts leaked forbidden value %q: %s", forbidden, raw)
		}
	}

	byAddr := map[string]*sdk.Fact{}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind == FactKindStateResource {
			byAddr[fact.Payload["address"].(string)] = fact
		}
		if fact.Kind == FactKindStateWarning && fact.Payload["warning_kind"] == WarningKindProviderSchemaNotCovered {
			t.Fatalf("unexpected provider_schema_not_covered warning: %#v", fact.Payload)
		}
	}

	for _, tc := range []struct {
		addr   string
		absent []string
	}{
		{"helm_release.app", []string{"values", "set"}},
		{"google_compute_instance.vm", []string{"metadata", "metadata_startup_script"}},
		{"aws_codebuild_project.ci", []string{"environment"}},
		{"kubernetes_config_map.cfg", []string{"data"}},
		{"aws_launch_configuration.lc", []string{"user_data"}},
		{"aws_sfn_state_machine.flow", []string{"definition"}},
		{"aws_elastic_beanstalk_environment.env", []string{"setting"}},
		{"azurerm_linux_virtual_machine.linux", []string{"user_data"}},
	} {
		fact := byAddr[tc.addr]
		if fact == nil {
			t.Fatalf("missing resource fact %q", tc.addr)
		}
		attrs, _ := fact.Payload["attributes"].(map[string]any)
		for _, key := range tc.absent {
			if val, present := attrs[key]; present {
				t.Errorf("%s attributes[%q] present (%#v), want 100%% absent", tc.addr, key, val)
			}
		}
	}

	// Non-hard-sensitive scalars on non-allowlisted types must also redact fail-closed.
	helmAttrs := byAddr["helm_release.app"].Payload["attributes"].(map[string]any)
	if !IsRedactedValue(helmAttrs["chart"]) {
		t.Fatalf("helm_release.app chart = %#v, want redacted marker", helmAttrs["chart"])
	}
	vmAttrs := byAddr["google_compute_instance.vm"].Payload["attributes"].(map[string]any)
	if !IsRedactedValue(vmAttrs["machine_type"]) {
		t.Fatalf("google_compute_instance.vm machine_type = %#v, want redacted marker", vmAttrs["machine_type"])
	}
}
