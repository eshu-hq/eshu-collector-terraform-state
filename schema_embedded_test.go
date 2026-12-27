// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/terraformschema"
)

// TestDefaultSchemaResolverCoversEmbeddedMultiMajorProviders proves
// defaultSchemaResolver loads real embedded schemas via terraformschema.Default()
// covering AWS v5/v6, Google/Google-Beta, Vault, Snowflake, Datadog, and Okta,
// including exact-major vs union-fallback resolution and write-only (_wo)
// sensitivity enforcement.
func TestDefaultSchemaResolverCoversEmbeddedMultiMajorProviders(t *testing.T) {
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", "")

	resolver, err := defaultSchemaResolver()
	if err != nil {
		t.Fatalf("defaultSchemaResolver() error = %v", err)
	}
	pa, ok := resolver.(ProviderAwareSchemaResolver)
	if !ok {
		t.Fatalf("defaultSchemaResolver() does not implement ProviderAwareSchemaResolver: %T", resolver)
	}
	sens, ok := resolver.(SchemaSensitiveAttributeReporter)
	if !ok {
		t.Fatalf("defaultSchemaResolver() does not implement SchemaSensitiveAttributeReporter: %T", resolver)
	}
	rtReporter, ok := resolver.(SchemaResourceTypeReporter)
	if !ok {
		t.Fatalf("defaultSchemaResolver() does not implement SchemaResourceTypeReporter: %T", resolver)
	}
	lister, ok := resolver.(SchemaResourceTypeLister)
	if !ok {
		t.Fatalf("defaultSchemaResolver() does not implement SchemaResourceTypeLister: %T", resolver)
	}
	if len(lister.CoveredResourceTypes()) < 1000 {
		t.Fatalf("CoveredResourceTypes() len = %d, want embedded multi-provider catalog (>=1000)", len(lister.CoveredResourceTypes()))
	}

	// Verify multi-major exact vs union resolution for AWS v5 and v6.
	v5, err := pa.ResolveForProvider(`provider["registry.terraform.io/hashicorp/aws"]`, 5, "aws_db_instance")
	if err != nil || v5.Mode != terraformschema.ResolutionExact {
		t.Fatalf("ResolveForProvider(aws v5, aws_db_instance) = (%+v, %v), want exact", v5.Mode, err)
	}
	v6, err := pa.ResolveForProvider(`provider["registry.terraform.io/hashicorp/aws"]`, 6, "aws_db_instance")
	if err != nil || v6.Mode != terraformschema.ResolutionExact {
		t.Fatalf("ResolveForProvider(aws v6, aws_db_instance) = (%+v, %v), want exact", v6.Mode, err)
	}
	union, err := pa.ResolveForProvider(`provider["registry.terraform.io/hashicorp/aws"].west`, 0, "aws_db_instance")
	if err != nil || union.Mode != terraformschema.ResolutionUnionFallback || len(union.MatchedMajors) < 2 {
		t.Fatalf("ResolveForProvider(aws union, aws_db_instance) = (mode=%s majors=%v err=%v), want union_fallback over >=2 majors", union.Mode, union.MatchedMajors, err)
	}

	// Verify embedded provider coverage across AWS, Google, Google-Beta, Vault, Snowflake, Datadog, Okta.
	for _, tc := range []struct {
		provider     string
		resourceType string
		safeAttr     string
		sensAttr     string
	}{
		{`provider["registry.terraform.io/hashicorp/aws"]`, "aws_acm_certificate", "domain_name", "private_key_wo"},
		{`provider["registry.terraform.io/hashicorp/google"]`, "google_secret_manager_secret_version", "secret", "secret_data_wo"},
		{`provider["registry.terraform.io/hashicorp/google-beta"]`, "google_compute_ssl_certificate", "name_prefix", "private_key_wo"},
		{`provider["registry.terraform.io/hashicorp/vault"]`, "vault_ad_secret_backend", "backend", "bindpass"},
		{`provider["registry.terraform.io/snowflakedb/snowflake"]`, "snowflake_account", "region", "email"},
		{`provider["registry.terraform.io/datadog/datadog"]`, "datadog_synthetics_global_variable", "description", "value_wo"},
		{`provider["registry.terraform.io/okta/okta"]`, "okta_ai_agent_provider", "source_name", "configuration"},
	} {
		if !rtReporter.HasResourceType(tc.resourceType) {
			t.Errorf("HasResourceType(%q) = false, want true", tc.resourceType)
		}
		if !pa.HasResourceTypeForProvider(tc.provider, 0, tc.resourceType) {
			t.Errorf("HasResourceTypeForProvider(%q, 0, %q) = false, want true", tc.provider, tc.resourceType)
		}
		if !pa.HasAttributeForProvider(tc.provider, 0, tc.resourceType, tc.safeAttr) {
			t.Errorf("HasAttributeForProvider(%q, 0, %q, %q) = false, want true", tc.provider, tc.resourceType, tc.safeAttr)
		}
		if !pa.IsSensitiveAttributeForProvider(tc.provider, 0, tc.resourceType, tc.sensAttr) {
			t.Errorf("IsSensitiveAttributeForProvider(%q, 0, %q, %q) = false, want true", tc.provider, tc.resourceType, tc.sensAttr)
		}
		if !sens.IsSensitiveAttribute(tc.resourceType, tc.sensAttr) {
			t.Errorf("IsSensitiveAttribute(%q, %q) = false, want true", tc.resourceType, tc.sensAttr)
		}
		if resolver.HasAttribute(tc.resourceType, tc.sensAttr) {
			t.Errorf("HasAttribute(%q, %q) = true, want false for sensitive/write-only attr", tc.resourceType, tc.sensAttr)
		}
	}

	// Any _wo attribute or nested _wo path must always report sensitive fail-closed.
	if !sens.IsSensitiveAttribute("aws_made_up_resource", "custom_value_wo") {
		t.Fatal("IsSensitiveAttribute(unknown, custom_value_wo) = false, want true")
	}
	if !sens.IsSensitiveAttribute("aws_made_up_resource", "nested.token_wo") {
		t.Fatal("IsSensitiveAttribute(unknown, nested.token_wo) = false, want true")
	}
}

// TestCollectEmbeddedSchemasPreserveSafeAttrsAndRedactWriteOnlyAndSensitive proves
// end-to-end Collect() with default embedded schemas preserves non-sensitive
// attributes across AWS/Google/Vault/Snowflake/Datadog/Okta while strictly
// redacting schema-sensitive and write-only (_wo) attributes with zero leaks.
func TestCollectEmbeddedSchemasPreserveSafeAttrsAndRedactWriteOnlyAndSensitive(t *testing.T) {
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", "")

	state := `{
		"version": 4,
		"terraform_version": "1.11.0",
		"serial": 12,
		"lineage": "lin-embedded-multi",
		"resources": [
			{
				"mode": "managed",
				"type": "aws_db_instance",
				"name": "primary",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:rds:us-east-1:123456789012:db:primary",
						"id": "db-primary",
						"engine": "postgres",
						"password_wo": "ephemeral-wo-db-secret-123"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "google_secret_manager_secret_version",
				"name": "app",
				"provider": "provider[\"registry.terraform.io/hashicorp/google\"]",
				"instances": [{
					"attributes": {
						"id": "projects/p/secrets/app/versions/1",
						"secret": "projects/p/secrets/app",
						"secret_data_wo": "gcp-wo-secret-456"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "datadog_synthetics_global_variable",
				"name": "api",
				"provider": "provider[\"registry.terraform.io/datadog/datadog\"]",
				"instances": [{
					"attributes": {
						"id": "dd-var-1",
						"name": "API_VAR",
						"description": "Synthetic monitor variable",
						"value_wo": "dd-wo-secret-789"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "vault_ad_secret_backend",
				"name": "ad",
				"provider": "provider[\"registry.terraform.io/hashicorp/vault\"]",
				"instances": [{
					"attributes": {
						"id": "ad",
						"backend": "ad",
						"bindpass": "vault-bindpass-secret-000"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "snowflake_account",
				"name": "analytics",
				"provider": "provider[\"registry.terraform.io/snowflakedb/snowflake\"]",
				"instances": [{
					"attributes": {
						"id": "analytics",
						"name": "ANALYTICS",
						"region": "AWS_US_EAST_1",
						"email": "secret-admin@corp.example"
					}
				}]
			},
			{
				"mode": "managed",
				"type": "okta_ai_agent_provider",
				"name": "ai",
				"provider": "provider[\"registry.terraform.io/okta/okta\"]",
				"instances": [{
					"attributes": {
						"id": "okta-ai-1",
						"source_name": "prod-agent",
						"configuration": "okta-secret-config-blob"
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:  testObservedAt(),
		SourceURI:   "s3://state-bucket/embedded/terraform.tfstate",
		BackendKind: BackendS3,
		Locator:     "s3://state-bucket/embedded/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	raw, err := json.Marshal(res.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(Facts) error = %v", err)
	}
	for _, secret := range []string{
		"ephemeral-wo-db-secret-123",
		"gcp-wo-secret-456",
		"dd-wo-secret-789",
		"vault-bindpass-secret-000",
		"secret-admin@corp.example",
		"okta-secret-config-blob",
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("emitted facts leaked sensitive/write-only value %q: %s", secret, raw)
		}
	}

	byAddr := map[string]*sdk.Fact{}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind == FactKindStateResource {
			byAddr[fact.Payload["address"].(string)] = fact
		}
		if fact.Kind == FactKindStateWarning && fact.Payload["warning_kind"] == WarningKindProviderSchemaNotCovered {
			t.Fatalf("unexpected provider_schema_not_covered warning for embedded providers: %#v", fact.Payload)
		}
	}

	awsDBAttrs := byAddr["aws_db_instance.primary"].Payload["attributes"].(map[string]any)
	if awsDBAttrs["engine"] != "postgres" {
		t.Fatalf("aws_db_instance engine = %#v, want preserved allowlisted attr", awsDBAttrs["engine"])
	}
	if _, leaked := awsDBAttrs["password_wo"]; leaked {
		t.Fatalf("aws_db_instance password_wo remained in attributes: %#v", awsDBAttrs)
	}
	if !hasRedaction(byAddr["aws_db_instance.primary"], "attributes.password_wo", ReasonKnownSensitiveKey) {
		t.Fatalf("missing redaction for aws_db_instance password_wo: %+v", byAddr["aws_db_instance.primary"].Redactions)
	}

	ddAttrs := byAddr["datadog_synthetics_global_variable.api"].Payload["attributes"].(map[string]any)
	if ddAttrs["id"] != "dd-var-1" || ddAttrs["name"] != "API_VAR" {
		t.Fatalf("datadog identity join keys = (%#v, %#v), want preserved", ddAttrs["id"], ddAttrs["name"])
	}
	if !IsRedactedValue(ddAttrs["description"]) {
		t.Fatalf("datadog non-allowlisted description = %#v, want redacted marker in default embedded mode", ddAttrs["description"])
	}
	if _, leaked := ddAttrs["value_wo"]; leaked {
		t.Fatalf("datadog value_wo remained in attributes: %#v", ddAttrs)
	}
	if !hasRedaction(byAddr["datadog_synthetics_global_variable.api"], "attributes.value_wo", ReasonKnownSensitiveKey) {
		t.Fatalf("missing redaction for datadog value_wo: %+v", byAddr["datadog_synthetics_global_variable.api"].Redactions)
	}

	vaultAttrs := byAddr["vault_ad_secret_backend.ad"].Payload["attributes"].(map[string]any)
	if vaultAttrs["id"] != "ad" {
		t.Fatalf("vault id = %#v, want preserved identity join key", vaultAttrs["id"])
	}
	if !IsRedactedValue(vaultAttrs["backend"]) {
		t.Fatalf("vault non-allowlisted backend = %#v, want redacted marker in default embedded mode", vaultAttrs["backend"])
	}
	if _, leaked := vaultAttrs["bindpass"]; leaked {
		t.Fatalf("vault bindpass remained in attributes: %#v", vaultAttrs)
	}

	sfAttrs := byAddr["snowflake_account.analytics"].Payload["attributes"].(map[string]any)
	if sfAttrs["id"] != "analytics" || sfAttrs["name"] != "ANALYTICS" {
		t.Fatalf("snowflake identity join keys = (%#v, %#v), want preserved", sfAttrs["id"], sfAttrs["name"])
	}
	if !IsRedactedValue(sfAttrs["region"]) {
		t.Fatalf("snowflake non-allowlisted region = %#v, want redacted marker in default embedded mode", sfAttrs["region"])
	}
	if _, leaked := sfAttrs["email"]; leaked {
		t.Fatalf("snowflake email remained in attributes: %#v", sfAttrs)
	}

	oktaAttrs := byAddr["okta_ai_agent_provider.ai"].Payload["attributes"].(map[string]any)
	if oktaAttrs["id"] != "okta-ai-1" {
		t.Fatalf("okta id = %#v, want preserved identity join key", oktaAttrs["id"])
	}
	if !IsRedactedValue(oktaAttrs["source_name"]) {
		t.Fatalf("okta non-allowlisted source_name = %#v, want redacted marker in default embedded mode", oktaAttrs["source_name"])
	}
	if _, leaked := oktaAttrs["configuration"]; leaked {
		t.Fatalf("okta configuration remained in attributes: %#v", oktaAttrs)
	}
}
