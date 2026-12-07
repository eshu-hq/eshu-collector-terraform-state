// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func anchorKindsOf(fact *sdk.Fact) map[string]string {
	out := map[string]string{}
	raw, ok := fact.Payload["correlation_anchors"].([]any)
	if !ok {
		return out
	}
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := m["anchor_kind"].(string)
		hash, _ := m["value_hash"].(string)
		out[kind] = hash
	}
	return out
}

func hasRedaction(fact *sdk.Fact, field, reason string) bool {
	for _, r := range fact.Redactions {
		if r.Field == field && (reason == "" || r.Reason == reason) {
			return true
		}
	}
	return false
}

// TestEightNewlyAllowlistedTypesAttributesAndAnchors proves all 8 newly
// allowlisted resource/data types emit only their allowlisted leaf dot-paths,
// emit physical correlation_anchors, and strictly omit/redact nested secrets.
func TestEightNewlyAllowlistedTypesAttributesAndAnchors(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version": "1.0",
		"terraform_version": "1.9.8",
		"serial": 41,
		"lineage": "lin-12307-allowlist",
		"resources": [
			{
				"module": "module.app", "mode": "managed", "type": "aws_autoscaling_group", "name": "this", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {
					"arn": "arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:1:autoScalingGroupName/app-asg",
					"id": "app-asg", "name": "app-asg", "name_prefix": "app-",
					"desired_capacity": 4, "min_size": 2, "max_size": 8, "health_check_type": "ELB",
					"target_group_arns": ["arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/app/111"],
					"vpc_zone_identifier": ["subnet-aaa", "subnet-bbb"],
					"launch_template": [{"id": "lt-123", "version": "$Latest", "name": "non-allowlisted-lt-name"}],
					"service_linked_role_arn": "arn:aws:iam::123456789012:role/non-allowlisted"
				}}]
			},
			{
				"mode": "managed", "type": "aws_launch_template", "name": "web", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {
					"arn": "arn:aws:ec2:us-east-1:123456789012:launch-template/lt-123",
					"id": "lt-123", "name": "web-lt", "name_prefix": "web-", "default_version": 1, "latest_version": 3,
					"image_id": "ami-0123456789", "instance_type": "m6i.large", "vpc_security_group_ids": ["sg-111"],
					"iam_instance_profile": [{"arn": "arn:aws:iam::123456789012:instance-profile/web", "name": "web-profile", "extra": "drop-me"}],
					"metadata_options": [{"http_endpoint": "enabled", "http_put_response_hop_limit": 1, "http_tokens": "required", "instance_metadata_tags": "disabled"}],
					"user_data": "IyEvYmluL2Jhc2gKZXhwb3J0IERCX1BBU1M9c3VwZXItc2VjcmV0LXVzZXJkYXRh"
				}}]
			},
			{
				"mode": "managed", "type": "aws_lb", "name": "edge", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {
					"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/edge/123",
					"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/edge/123",
					"name": "edge-alb", "name_prefix": "", "dns_name": "edge-alb.us-east-1.elb.amazonaws.com",
					"drop_invalid_header_fields": true, "internal": false, "load_balancer_type": "application",
					"security_groups": ["sg-edge"], "subnets": ["subnet-pub-1", "subnet-pub-2"],
					"access_logs": [{"bucket": "edge-logs", "enabled": true, "prefix": "alb", "extra": "drop-me"}]
				}}]
			},
			{
				"mode": "managed", "type": "aws_lb_target_group", "name": "api", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {
					"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/222",
					"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/222",
					"name": "api-tg", "name_prefix": "api-", "port": 8080, "protocol": "HTTP", "target_type": "ip", "vpc_id": "vpc-123"
				}}]
			},
			{
				"mode": "data", "type": "aws_lb_target_group", "name": "shared", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {
					"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/shared/333",
					"id": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/shared/333",
					"name": "shared-tg", "name_prefix": "shared-prefix-should-redact", "port": 443, "protocol": "HTTPS", "target_type": "instance", "vpc_id": "vpc-shared"
				}}]
			},
			{
				"mode": "managed",
				"type": "aws_lb_listener_rule",
				"name": "route",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener-rule/app/edge/123/456/789",
						"id": "rule-789",
						"listener_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/edge/123/456",
						"priority": 10,
						"action": [
							{
								"order": 1,
								"type": "authenticate-oidc",
								"authenticate_oidc": [{
									"client_id": "oidc-client-drop",
									"client_secret": "super-secret-oidc-client-secret"
								}]
							},
							{
								"order": 2,
								"type": "forward",
								"target_group_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/api/222"
							}
						],
						"condition": [
							{"host_header": [{"values": ["api.example.com"]}], "path_pattern": []},
							{"host_header": [], "path_pattern": [{"values": ["/v1/*"]}]}
						]
					}
				}]
			},
			{
				"mode": "managed", "type": "aws_wafv2_web_acl", "name": "edge_acl", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {
					"arn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge/111", "id": "waf-111", "name": "edge-waf",
					"description": "Edge protection", "scope": "REGIONAL", "capacity": 250,
					"visibility_config": [{"cloudwatch_metrics_enabled": true, "metric_name": "edge-waf-metric", "sampled_requests_enabled": true, "extra_nested": "drop-me"}]
				}}]
			},
			{
				"mode": "managed",
				"type": "aws_opensearch_domain",
				"name": "search",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{
					"attributes": {
						"arn": "arn:aws:es:us-east-1:123456789012:domain/prod-search",
						"id": "arn:aws:es:us-east-1:123456789012:domain/prod-search",
						"domain_id": "123456789012/prod-search",
						"domain_name": "prod-search",
						"engine_version": "OpenSearch_2.11",
						"advanced_security_options": [{
							"enabled": true,
							"anonymous_auth_enabled": false,
							"internal_user_database_enabled": true,
							"master_user_options": [{
								"master_user_name": "admin-drop",
								"master_user_password": "super-secret-opensearch-password"
							}],
							"saml_options": [{"idp": {"metadata_content": "super-secret-saml-xml"}}],
							"jwt_options": [{"public_key": "super-secret-jwt-key"}]
						}],
						"domain_endpoint_options": [{"enforce_https": true, "tls_security_policy": "Policy-Min-TLS-1-2-2019-07"}],
						"encrypt_at_rest": [{"enabled": true, "kms_key_id": "drop-unlisted-kms"}],
						"node_to_node_encryption": [{"enabled": true}],
						"vpc_options": [{"vpc_id": "vpc-123", "subnet_ids": ["subnet-1"], "security_group_ids": ["sg-search"]}]
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/prod/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, err := json.Marshal(res.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(Facts) error = %v", err)
	}
	for _, forbidden := range []string{
		"IyEvYmluL2Jhc2gKZXhwb3J0IERCX1BBU1M9c3VwZXItc2VjcmV0LXVzZXJkYXRh",
		"super-secret-oidc-client-secret",
		"oidc-client-drop",
		"super-secret-opensearch-password",
		"admin-drop",
		"super-secret-saml-xml",
		"super-secret-jwt-key",
		"non-allowlisted-lt-name",
		"drop-unlisted-kms",
		"shared-prefix-should-redact",
		"drop-me",
	} {
		if strings.Contains(string(rawAll), forbidden) {
			t.Fatalf("emitted facts leaked forbidden/non-allowlisted value %q", forbidden)
		}
	}

	byAddr := map[string]*sdk.Fact{}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind == FactKindStateResource {
			byAddr[fact.Payload["address"].(string)] = fact
		}
		if fact.Kind == FactKindStateWarning && fact.Payload["warning_kind"] == WarningKindProviderSchemaNotCovered {
			t.Fatalf("unexpected provider_schema_not_covered warning for allowlisted types: %#v", fact.Payload)
		}
	}

	// 1. External-module aws_autoscaling_group.
	asg := byAddr["module.app.aws_autoscaling_group.this"]
	if asg == nil {
		t.Fatalf("missing module.app.aws_autoscaling_group.this in %v", byAddr)
	}
	asgAttrs := asg.Payload["attributes"].(map[string]any)
	if asgAttrs["health_check_type"] != "ELB" || asgAttrs["name_prefix"] != "app-" {
		t.Fatalf("asg attributes = %#v", asgAttrs)
	}
	asgLT := asgAttrs["launch_template"].([]any)[0].(map[string]any)
	if asgLT["id"] != "lt-123" || asgLT["version"] != "$Latest" || len(asgLT) != 2 {
		t.Fatalf("asg launch_template not pruned to id/version: %#v", asgLT)
	}
	if !IsRedactedValue(asgAttrs["service_linked_role_arn"]) {
		t.Fatalf("asg non-allowlisted scalar = %#v, want redacted", asgAttrs["service_linked_role_arn"])
	}
	for _, k := range []string{"arn", "id", "name"} {
		if anchorKindsOf(asg)[k] == "" {
			t.Fatalf("module.app.aws_autoscaling_group.this missing %q anchor: %v", k, anchorKindsOf(asg))
		}
	}

	// 2. aws_launch_template redacts user_data and preserves allowlisted leaves.
	lt := byAddr["aws_launch_template.web"]
	ltAttrs := lt.Payload["attributes"].(map[string]any)
	if _, present := ltAttrs["user_data"]; present {
		t.Fatalf("aws_launch_template.user_data remained in attributes: %#v", ltAttrs["user_data"])
	}
	if !hasRedaction(lt, "attributes.user_data", ReasonKnownSensitiveKey) {
		t.Fatalf("missing redaction record for aws_launch_template.user_data: %+v", lt.Redactions)
	}
	meta := ltAttrs["metadata_options"].([]any)[0].(map[string]any)
	if meta["http_endpoint"] != "enabled" || meta["http_put_response_hop_limit"] != json.Number("1") {
		t.Fatalf("lt metadata_options = %#v, want http_endpoint=enabled and hop_limit=1", meta)
	}
	if _, leaked := meta["instance_metadata_tags"]; leaked {
		t.Fatalf("lt metadata_options leaked non-allowlisted key: %#v", meta)
	}
	// eshu-sdk/collector@v0.2.0-rc.4 rejects map key "http_tokens" via
	// sensitiveQueryPattern until carved out in redactionSafePayloadKeys;
	// fail closed while sdk.IsSensitiveKeyName("http_tokens") is true so host
	// validation accepts the fact, and preserve it once carved out.
	if sdk.IsSensitiveKeyName("http_tokens") {
		if _, present := meta["http_tokens"]; present {
			t.Fatalf("http_tokens must be omitted while sdk.IsSensitiveKeyName rejects it: %#v", meta)
		}
		if !hasRedaction(lt, "attributes.metadata_options.http_tokens", ReasonKnownSensitiveKey) {
			t.Fatalf("missing redaction record for http_tokens: %+v", lt.Redactions)
		}
	} else if meta["http_tokens"] != "required" {
		t.Fatalf("lt metadata_options[http_tokens] = %#v, want required", meta["http_tokens"])
	}
	if len(anchorKindsOf(lt)) != 3 {
		t.Fatalf("aws_launch_template anchors = %v, want arn/id/name", anchorKindsOf(lt))
	}

	// 3. data.aws_lb_target_group uses data. allowlist (7 safe keys, name_prefix redacted).
	dataTG := byAddr["data.aws_lb_target_group.shared"]
	if dataTG.Payload["mode"] != "data" || dataTG.Payload["type"] != "aws_lb_target_group" {
		t.Fatalf("dataTG mode/type = (%v, %v)", dataTG.Payload["mode"], dataTG.Payload["type"])
	}
	dataTGAttrs := dataTG.Payload["attributes"].(map[string]any)
	for _, key := range []string{"arn", "id", "name", "port", "protocol", "target_type", "vpc_id"} {
		if _, ok := dataTGAttrs[key]; !ok || IsRedactedValue(dataTGAttrs[key]) {
			t.Fatalf("data.aws_lb_target_group missing safe metadata %q: %#v", key, dataTGAttrs[key])
		}
	}
	if !IsRedactedValue(dataTGAttrs["name_prefix"]) {
		t.Fatalf("data.aws_lb_target_group name_prefix = %#v, want redacted (managed-only key)", dataTGAttrs["name_prefix"])
	}
	for _, k := range []string{"arn", "id", "name"} {
		if anchorKindsOf(dataTG)[k] == "" {
			t.Fatalf("data.aws_lb_target_group missing %q anchor: %v", k, anchorKindsOf(dataTG))
		}
	}

	// 4. aws_lb_listener_rule prunes authenticate_oidc and records client_secret redaction.
	rule := byAddr["aws_lb_listener_rule.route"]
	if !hasRedaction(rule, "attributes.action.authenticate_oidc.client_secret", ReasonKnownSensitiveKey) {
		t.Fatalf("missing redaction for authenticate_oidc.client_secret: %+v", rule.Redactions)
	}
	ruleAttrs := rule.Payload["attributes"].(map[string]any)
	conds := ruleAttrs["condition"].([]any)
	if len(conds) != 2 {
		t.Fatalf("listener rule conditions = %#v, want 2 entries", conds)
	}
	if anchorKindsOf(rule)["arn"] == "" || anchorKindsOf(rule)["id"] == "" {
		t.Fatalf("aws_lb_listener_rule anchors = %v", anchorKindsOf(rule))
	}

	// 5. aws_opensearch_domain preserves FGAC booleans and records master_user_password redaction.
	osDomain := byAddr["aws_opensearch_domain.search"]
	if !hasRedaction(osDomain, "attributes.advanced_security_options.master_user_options.master_user_password", ReasonKnownSensitiveKey) {
		t.Fatalf("missing redaction for master_user_password: %+v", osDomain.Redactions)
	}
	osAttrs := osDomain.Payload["attributes"].(map[string]any)
	fgac := osAttrs["advanced_security_options"].([]any)[0].(map[string]any)
	if fgac["enabled"] != true || fgac["anonymous_auth_enabled"] != false || fgac["internal_user_database_enabled"] != true || len(fgac) != 3 {
		t.Fatalf("opensearch advanced_security_options = %#v", fgac)
	}
	if anchorKindsOf(osDomain)["arn"] == "" || anchorKindsOf(osDomain)["id"] == "" {
		t.Fatalf("aws_opensearch_domain anchors = %v", anchorKindsOf(osDomain))
	}

	// 6. aws_lb, aws_lb_target_group, aws_wafv2_web_acl emit allowlisted leaves + anchors.
	for _, addr := range []string{"aws_lb.edge", "aws_lb_target_group.api", "aws_wafv2_web_acl.edge_acl"} {
		f := byAddr[addr]
		if f == nil || len(anchorKindsOf(f)) != 3 {
			t.Fatalf("%s missing or incomplete anchors: %v", addr, f)
		}
	}
	lbLogs := byAddr["aws_lb.edge"].Payload["attributes"].(map[string]any)["access_logs"].([]any)[0].(map[string]any)
	if lbLogs["bucket"] != "edge-logs" || lbLogs["extra"] != nil {
		t.Fatalf("aws_lb.edge access_logs = %#v, want bucket=edge-logs without extra", lbLogs)
	}
	apiTGAttrs := byAddr["aws_lb_target_group.api"].Payload["attributes"].(map[string]any)
	if apiTGAttrs["port"] != json.Number("8080") || apiTGAttrs["vpc_id"] != "vpc-123" {
		t.Fatalf("aws_lb_target_group.api attrs = %#v, want port=8080 and vpc_id=vpc-123", apiTGAttrs)
	}
	wafVis := byAddr["aws_wafv2_web_acl.edge_acl"].Payload["attributes"].(map[string]any)["visibility_config"].([]any)[0].(map[string]any)
	if wafVis["metric_name"] != "edge-waf-metric" || wafVis["extra_nested"] != nil {
		t.Fatalf("aws_wafv2_web_acl.edge_acl visibility_config = %#v, want metric_name without extra_nested", wafVis)
	}
}

// TestDataAndMultiInstanceNewAllowlistedTypes proves data. prefix and
// count/for_each hashed per-instance addressing work together on the new types.
func TestDataAndMultiInstanceNewAllowlistedTypes(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version": "1.0",
		"terraform_version": "1.9.8",
		"serial": 43,
		"lineage": "lin-12307-multi",
		"resources": [
			{
				"mode": "data",
				"type": "aws_lb_target_group",
				"name": "pools",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [
					{"index_key": "blue-pool@internal", "attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/blue/1", "id": "tg-blue", "name": "blue", "port": 80, "protocol": "HTTP", "target_type": "ip", "vpc_id": "vpc-1"}},
					{"index_key": "green-pool@internal", "attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:1:targetgroup/green/2", "id": "tg-green", "name": "green", "port": 80, "protocol": "HTTP", "target_type": "ip", "vpc_id": "vpc-1"}}
				]
			},
			{
				"mode": "managed",
				"type": "aws_lb_listener_rule",
				"name": "rules",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [
					{"index_key": 0, "attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:1:listener-rule/0", "id": "rule-0", "listener_arn": "arn:aws:elasticloadbalancing:us-east-1:1:listener/1", "priority": 100}},
					{"index_key": 1, "attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:1:listener-rule/1", "id": "rule-1", "listener_arn": "arn:aws:elasticloadbalancing:us-east-1:1:listener/1", "priority": 200}}
				]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/multi/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, leaked := range []string{"blue-pool@internal", "green-pool@internal"} {
		if strings.Contains(string(rawAll), leaked) {
			t.Fatalf("raw for_each key %q leaked into facts", leaked)
		}
	}

	dataTGs := 0
	rules := 0
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind != FactKindStateResource {
			continue
		}
		addr := fact.Payload["address"].(string)
		switch {
		case strings.HasPrefix(addr, "data.aws_lb_target_group.pools[key:"):
			dataTGs++
			if fact.Payload["mode"] != "data" {
				t.Fatalf("data TG mode = %v, want data", fact.Payload["mode"])
			}
			attrs := fact.Payload["attributes"].(map[string]any)
			if attrs["protocol"] != "HTTP" || anchorKindsOf(fact)["arn"] == "" {
				t.Fatalf("data TG instance %s missing allowlisted attrs/anchors: %#v", addr, fact.Payload)
			}
		case strings.HasPrefix(addr, "aws_lb_listener_rule.rules[key:"):
			rules++
			if fact.Payload["mode"] != "managed" || anchorKindsOf(fact)["id"] == "" {
				t.Fatalf("listener rule instance %s missing mode/anchors: %#v", addr, fact.Payload)
			}
		}
	}
	if dataTGs != 2 || rules != 2 {
		t.Fatalf("distinct multi-instance counts = (dataTGs=%d, rules=%d), want (2, 2)", dataTGs, rules)
	}
}

// TestCompositeOnlyPrefixUnexpectedScalarFailsClosed proves non-nil scalar
// values placed on composite-only allowlist prefixes redact fail-closed while
// valid allowlisted leaf scalars, identity join keys, and nulls remain intact.
func TestCompositeOnlyPrefixUnexpectedScalarFailsClosed(t *testing.T) {
	t.Parallel()

	state := `{"serial":48,"lineage":"lin-scalar-prefix","resources":[
		{"mode":"managed","type":"aws_opensearch_domain","name":"scalar_prefix","instances":[{"attributes":{
			"arn":"arn:aws:es:us-east-1:123456789012:domain/scalar-es","id":"scalar-es","domain_name":"scalar-es",
			"advanced_security_options":"unexpected-opensearch-scalar","encrypt_at_rest":null
		}}]},
		{"mode":"managed","type":"aws_autoscaling_group","name":"scalar_prefix","instances":[{"attributes":{
			"arn":"arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:1:autoScalingGroupName/scalar-asg",
			"id":"scalar-asg","name":"scalar-asg","launch_template":"unexpected-lt-scalar"
		}}]}
	]}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/scalar-prefix/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, leaked := range []string{"unexpected-opensearch-scalar", "unexpected-lt-scalar"} {
		if strings.Contains(string(rawAll), leaked) {
			t.Fatalf("unexpected scalar on composite prefix leaked %q: %s", leaked, rawAll)
		}
	}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind != FactKindStateResource {
			continue
		}
		attrs := fact.Payload["attributes"].(map[string]any)
		switch fact.Payload["address"] {
		case "aws_opensearch_domain.scalar_prefix":
			if !IsRedactedValue(attrs["advanced_security_options"]) || !hasRedaction(fact, "attributes.advanced_security_options", ReasonUnknownProviderSchema) {
				t.Fatalf("aws_opensearch_domain advanced_security_options = %#v, redactions = %+v", attrs["advanced_security_options"], fact.Redactions)
			}
			if attrs["domain_name"] != "scalar-es" || attrs["encrypt_at_rest"] != nil {
				t.Fatalf("aws_opensearch_domain expected domain_name=scalar-es and encrypt_at_rest=nil, got %#v", attrs)
			}
		case "aws_autoscaling_group.scalar_prefix":
			if !IsRedactedValue(attrs["launch_template"]) || !hasRedaction(fact, "attributes.launch_template", ReasonUnknownProviderSchema) {
				t.Fatalf("aws_autoscaling_group launch_template = %#v, redactions = %+v", attrs["launch_template"], fact.Redactions)
			}
			if attrs["name"] != "scalar-asg" {
				t.Fatalf("aws_autoscaling_group name = %#v, want scalar-asg", attrs["name"])
			}
		}
	}
}
