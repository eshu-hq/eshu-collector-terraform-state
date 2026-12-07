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
// secret-bearing resource types never emit secret attributes or
// correlation_anchors.
func TestSensitiveAttributesAndSecretBearingTypesSuppressAnchors(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version": "1.0", "terraform_version": "1.9.8", "serial": 42, "lineage": "lin-12307-sensitive",
		"resources": [
			{"mode": "managed", "type": "aws_secretsmanager_secret_version", "name": "db", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {"arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCd", "id": "secret-id-1", "name": "prod-db-secret", "secret_string": "super-secret-db-creds"}, "sensitive_attributes": [[{"type": "get_attr", "value": "secret_string"}]]}]},
			{"mode": "managed", "type": "tls_private_key", "name": "ssh", "provider": "provider[\"registry.terraform.io/hashicorp/tls\"]",
				"instances": [{"attributes": {"id": "tls-key-id", "name": "ssh-key"}}]},
			{"mode": "managed", "type": "aws_lb_target_group", "name": "sensitive_marked", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/sens/999", "id": "tg-sens-999", "name": "sensitive-tg-name", "port": 8443}, "sensitive_attributes": [[{"type": "get_attr", "value": "arn"}], [{"type": "get_attr", "value": "port"}]]}]},
			{"mode": "managed", "type": "aws_opensearch_domain", "name": "nested_sensitive", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {"arn": "arn:aws:es:us-east-1:123456789012:domain/sens-es", "domain_name": "sens-es", "advanced_security_options": [{"enabled": true, "anonymous_auth_enabled": false}]}, "sensitive_attributes": [[{"type": "get_attr", "value": "advanced_security_options"}, {"type": "index", "value": {"value": 0, "type": "number"}}, {"type": "get_attr", "value": "enabled"}]]}]},
			{"mode": "managed", "type": "aws_lb_target_group", "name": "root_sensitive", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/root/000", "id": "root-sens-id", "name": "root-sens-name", "tags": {"env": "secret-env"}}, "sensitive_attributes": [[]]}]},
			{"mode": "managed", "type": "aws_lb_target_group", "name": "malformed_sensitive", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {"arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/bad/000", "id": "bad-sens-id"}, "sensitive_attributes": {"unexpected": true}}]},
			{"mode": "data", "type": "terraform_remote_state", "name": "network", "provider": "provider[\"terraform.io/builtin/terraform\"]",
				"instances": [{"attributes": {"id": "remote-net-1", "backend": "s3", "config": {"bucket": "state-bucket", "access_key": "AKIASECRET"}, "outputs": {"vpc_id": "vpc-123", "db_password": "remote-secret-password"}, "workspace": "prod"}}]},
			{"mode": "data", "type": "aws_autoscaling_group", "name": "mode_isolated", "provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [{"attributes": {"arn": "", "id": "asg-data-1", "name": null, "desired_capacity": 9}}]}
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
	bundle := `{"provider_schemas":{"registry.terraform.io/hashicorp/aws":{
		"resource_schemas":{"aws_launch_template":{"block":{"attributes":{"arn":{},"id":{},"name":{},"account_id":{},"region":{},"user_data":{}}}}},
		"data_source_schemas":{"terraform_remote_state":{"block":{"attributes":{"id":{},"outputs":{},"config":{}}}},
			"aws_caller_identity":{"block":{"attributes":{"account_id":{},"arn":{},"id":{}}}}}
	}}}`
	if err := os.WriteFile(filepath.Join(schemaDir, "aws.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", schemaDir)

	state := `{"serial":44,"lineage":"lin-schema-12307","resources":[
		{"mode":"managed","type":"aws_launch_template","name":"lt","instances":[{"attributes":{"arn":"arn:aws:ec2:us-east-1:123456789012:launch-template/lt-9","id":"lt-9","name":"lt-nine","account_id":"123456789012","region":"us-east-1","user_data":"super-secret-schema-dir-userdata"}}]},
		{"mode":"data","type":"terraform_remote_state","name":"core","instances":[{"attributes":{"id":"core-1","outputs":{"token":"super-secret-remote-token"},"config":{"token":"super-secret-backend-token"}}}]},
		{"mode":"data","type":"aws_caller_identity","name":"current","instances":[{"attributes":{"account_id":"123456789012","arn":"arn:aws:iam::123456789012:root","id":"123456789012"}}]}
	]}`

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

// TestSensitiveAttributesIndexStepTypes proves string/bool/malformed index
// steps truncate fail-closed to the parent path (covering map(object) and
// set(string)) while numeric and composite-set index steps narrow to the leaf.
func TestSensitiveAttributesIndexStepTypes(t *testing.T) {
	schemaDir := t.TempDir()
	bundle := `{"provider_schemas":{"registry.terraform.io/hashicorp/aws":{"resource_schemas":{
		"aws_example_complex":{"block":{"attributes":{"id":{},"endpoints":{},"allowed_hosts":{},"bool_set":{},"bad_index":{},"items":{},"blocks":{}}}}
	}}}}`
	if err := os.WriteFile(filepath.Join(schemaDir, "aws.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", schemaDir)

	state := `{"serial":45,"lineage":"lin-index-types","resources":[{
		"mode":"managed","type":"aws_example_complex","name":"c","instances":[{
			"attributes":{
				"id":"complex-1",
				"endpoints":{"primary":{"cred_val":"map-secret-val","label":"prod"}},
				"allowed_hosts":["set-secret-item","other-item"],
				"bool_set":[true,false],
				"bad_index":{"a":{"inner":"bad-index-secret"}},
				"items":[{"internal_url":"list-secret-item","public_val":"list-public-ok"}],
				"blocks":[{"internal_url":"setobj-secret-item","public_val":"setobj-public-ok"}]
			},
			"sensitive_attributes":[
				[{"type":"get_attr","value":"endpoints"},{"type":"index","value":{"value":"primary","type":"string"}},{"type":"get_attr","value":"cred_val"}],
				[{"type":"get_attr","value":"allowed_hosts"},{"type":"index","value":{"value":"set-secret-item","type":"string"}}],
				[{"type":"get_attr","value":"bool_set"},{"type":"index","value":{"value":true,"type":"bool"}}],
				[{"type":"get_attr","value":"bad_index"},{"type":"index","value":{}},{"type":"get_attr","value":"inner"}],
				[{"type":"get_attr","value":"items"},{"type":"index","value":{"value":0,"type":"number"}},{"type":"get_attr","value":"internal_url"}],
				[{"type":"get_attr","value":"blocks"},{"type":"index","value":{"value":{"public_val":"setobj-public-ok","internal_url":"setobj-secret-item"},"type":["object",{"public_val":"string","internal_url":"string"}]}},{"type":"get_attr","value":"internal_url"}]
			]
		}]
	}]}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/index/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, secret := range []string{"map-secret-val", "set-secret-item", "bad-index-secret", "list-secret-item", "setobj-secret-item"} {
		if strings.Contains(string(rawAll), secret) {
			t.Fatalf("emitted facts leaked sensitive indexed value %q: %s", secret, rawAll)
		}
	}

	var fact *sdk.Fact
	for i := range res.Facts {
		if res.Facts[i].Kind == FactKindStateResource {
			fact = &res.Facts[i]
			break
		}
	}
	if fact == nil {
		t.Fatal("missing aws_example_complex resource fact")
	}
	attrs := fact.Payload["attributes"].(map[string]any)
	for _, dropped := range []string{"endpoints", "allowed_hosts", "bool_set", "bad_index"} {
		if _, present := attrs[dropped]; present {
			t.Fatalf("fail-closed sensitive parent %q remained in attributes: %#v", dropped, attrs[dropped])
		}
		if !hasRedaction(fact, "attributes."+dropped, ReasonKnownSensitiveKey) {
			t.Fatalf("missing redaction for %q: %+v", dropped, fact.Redactions)
		}
	}
	item := attrs["items"].([]any)[0].(map[string]any)
	if item["public_val"] != "list-public-ok" || len(item) != 1 {
		t.Fatalf("list(object) items = %#v, want only public_val", item)
	}
	block := attrs["blocks"].([]any)[0].(map[string]any)
	if block["public_val"] != "setobj-public-ok" || len(block) != 1 {
		t.Fatalf("set(object) blocks = %#v, want only public_val", block)
	}
}

// TestSchemaDirPartialSchemaDoesNotMergeCompositePrefixes proves an operator
// schema bundle defining partial aws_opensearch_domain / aws_lb_listener_rule
// schemas never inherits unfiltered composite prefixes from the drift allowlist.
func TestSchemaDirPartialSchemaDoesNotMergeCompositePrefixes(t *testing.T) {
	schemaDir := t.TempDir()
	bundle := `{"provider_schemas":{"registry.terraform.io/hashicorp/aws":{"resource_schemas":{
		"aws_opensearch_domain":{"block":{"attributes":{"arn":{},"id":{},"domain_name":{}}}},
		"aws_lb_listener_rule":{"block":{"attributes":{"arn":{},"id":{},"priority":{}}}}
	}}}}`
	if err := os.WriteFile(filepath.Join(schemaDir, "partial.json"), []byte(bundle), 0o600); err != nil {
		t.Fatalf("WriteFile error = %v", err)
	}
	t.Setenv("ESHU_TERRAFORM_SCHEMA_DIR", schemaDir)

	state := `{"serial":46,"lineage":"lin-partial-schema","resources":[
		{"mode":"managed","type":"aws_opensearch_domain","name":"partial","instances":[{"attributes":{
			"arn":"arn:aws:es:us-east-1:123456789012:domain/partial-es","id":"partial-es","domain_name":"partial-es",
			"advanced_security_options":[{"enabled":true,"master_user_options":[{"master_user_name":"partial-admin-user","master_user_password":"partial-admin-password"}],"saml_options":[{"idp":{"metadata_content":"partial-saml-xml"}}]}]
		}}]},
		{"mode":"managed","type":"aws_lb_listener_rule","name":"partial","instances":[{"attributes":{
			"arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:listener-rule/app/p/1/2/3","id":"rule-p","priority":5,
			"action":[{"order":1,"type":"authenticate-oidc","authenticate_oidc":[{"client_id":"partial-oidc-client-id","client_secret":"partial-oidc-secret"}]}]
		}}]}
	]}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/partial/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, forbidden := range []string{"partial-saml-xml", "partial-admin-user", "partial-admin-password", "partial-oidc-client-id", "partial-oidc-secret"} {
		if strings.Contains(string(rawAll), forbidden) {
			t.Fatalf("partial schema-dir leaked composite field %q: %s", forbidden, rawAll)
		}
	}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind != FactKindStateResource {
			continue
		}
		attrs := fact.Payload["attributes"].(map[string]any)
		switch fact.Payload["address"] {
		case "aws_opensearch_domain.partial":
			if _, ok := attrs["advanced_security_options"]; ok || attrs["domain_name"] != "partial-es" {
				t.Fatalf("aws_opensearch_domain.partial attrs = %#v", attrs)
			}
		case "aws_lb_listener_rule.partial":
			if _, ok := attrs["action"]; ok || attrs["priority"] != json.Number("5") {
				t.Fatalf("aws_lb_listener_rule.partial attrs = %#v", attrs)
			}
		}
	}
}

// TestSensitiveAttributesSuppressIncidentRoutingFields proves PagerDuty and
// alert-route co-emitted facts obey instance sensitive_attributes (both root []
// and per-attribute paths such as arn or escalation_policy).
func TestSensitiveAttributesSuppressIncidentRoutingFields(t *testing.T) {
	t.Parallel()

	state := `{"serial":47,"lineage":"lin-routing-sens","resources":[
		{"mode":"managed","type":"pagerduty_service","name":"root_sens","provider":"provider[\"registry.terraform.io/pagerduty/pagerduty\"]",
			"instances":[{"attributes":{"id":"PD-ROOT-ID","name":"pd-root-secret-name","escalation_policy":"EP-ROOT-SECRET","alert_creation":"create_alerts_and_incidents"},"sensitive_attributes":[[]]}]},
		{"mode":"managed","type":"pagerduty_service","name":"partial_sens","provider":"provider[\"registry.terraform.io/pagerduty/pagerduty\"]",
			"instances":[{"attributes":{"id":"PD-PARTIAL-ID","name":"pd-partial-name","escalation_policy":"EP-PARTIAL-SECRET"},"sensitive_attributes":[[{"type":"get_attr","value":"escalation_policy"}]]}]},
		{"mode":"managed","type":"aws_sns_topic","name":"pagerduty_root_sens","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:sns:us-east-1:123456789012:pagerduty-root-secret","name":"pagerduty-root-topic"},"sensitive_attributes":[[]]}]},
		{"mode":"managed","type":"aws_sns_topic","name":"pagerduty_arn_sens","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:sns:us-east-1:123456789012:pagerduty-arn-secret","name":"pagerduty-arn-topic"},"sensitive_attributes":[[{"type":"get_attr","value":"arn"}]]}]}
	]}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/routing-sens/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, secret := range []string{"PD-ROOT-ID", "EP-ROOT-SECRET", "EP-PARTIAL-SECRET", "arn:aws:sns:us-east-1:123456789012:pagerduty-root-secret", "arn:aws:sns:us-east-1:123456789012:pagerduty-arn-secret"} {
		if strings.Contains(string(rawAll), secret) {
			t.Fatalf("incident routing facts leaked sensitive value %q: %s", secret, rawAll)
		}
	}

	pdByAddr := map[string]*sdk.Fact{}
	routeByAddr := map[string]*sdk.Fact{}
	for i := range res.Facts {
		fact := &res.Facts[i]
		switch fact.Kind {
		case FactKindIncidentAppliedPagerDutyResource:
			pdByAddr[fact.Payload["terraform_state_address"].(string)] = fact
		case FactKindIncidentAppliedAlertRoute:
			routeByAddr[fact.Payload["terraform_state_address"].(string)] = fact
		}
	}
	pdRoot := pdByAddr["pagerduty_service.root_sens"]
	if pdRoot == nil || pdRoot.Payload["redaction_state"] != "redacted" || pdRoot.Payload["provider_object_id"] != nil || pdRoot.Payload["name_fingerprint"] != nil || pdRoot.Payload["escalation_policy_reference"] != nil {
		t.Fatalf("pagerduty_service.root_sens = %#v", pdRoot)
	}
	pdPartial := pdByAddr["pagerduty_service.partial_sens"]
	if pdPartial == nil || pdPartial.Payload["redaction_state"] != "redacted" || pdPartial.Payload["provider_object_id"] != "PD-PARTIAL-ID" || pdPartial.Payload["escalation_policy_reference"] != nil || !hasRedaction(pdPartial, "attributes.escalation_policy", ReasonKnownSensitiveKey) {
		t.Fatalf("pagerduty_service.partial_sens = %#v", pdPartial)
	}
	routeRoot := routeByAddr["aws_sns_topic.pagerduty_root_sens"]
	if routeRoot == nil || routeRoot.Payload["redaction_state"] != "redacted" || routeRoot.Payload["aws_arn"] != nil || routeRoot.Payload["name_fingerprint"] != nil {
		t.Fatalf("aws_sns_topic.pagerduty_root_sens = %#v", routeRoot)
	}
	routeARN := routeByAddr["aws_sns_topic.pagerduty_arn_sens"]
	if routeARN == nil || routeARN.Payload["redaction_state"] != "redacted" || routeARN.Payload["aws_arn"] != nil || routeARN.Payload["name_fingerprint"] == nil || !hasRedaction(routeARN, "attributes.arn", ReasonKnownSensitiveKey) {
		t.Fatalf("aws_sns_topic.pagerduty_arn_sens = %#v", routeARN)
	}
}

// TestSensitiveAttributesTagMapMemberGranularity proves string-indexed tag
// paths drop only the sensitive tag key(s) while preserving non-sensitive
// sibling tag observations, whereas direct [get_attr("tags")] and root []
// suppress all tag observations for the resource.
func TestSensitiveAttributesTagMapMemberGranularity(t *testing.T) {
	t.Parallel()

	state := `{"serial":49,"lineage":"lin-tag-member-sens","resources":[
		{"mode":"managed","type":"aws_lb_target_group","name":"member_sens","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/member/1","id":"tg-member-1","name":"member-tg",
				"tags":{"env":"prod","owner_pin":"shh-owner-pin-secret","app.k8s/secret":"shh-dot-tag-secret"},
				"tags_all":{"env":"prod","owner_pin":"shh-owner-pin-all"}},
				"sensitive_attributes":[
					[{"type":"get_attr","value":"tags"},{"type":"index","value":{"value":"owner_pin","type":"string"}}],
					[{"type":"get_attr","value":"tags"},{"type":"index","value":{"type":"string","value":"app.k8s/secret"}}],
					[{"type":"get_attr","value":"tags_all"},{"type":"index","value":{"value":"owner_pin","type":"string"}}]
				]}]},
		{"mode":"managed","type":"aws_lb_target_group","name":"direct_tags","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/direct/2","id":"tg-direct-2","name":"direct-tg",
				"tags":{"env":"prod","owner_pin":"shh-direct-tags"}},
				"sensitive_attributes":[[{"type":"get_attr","value":"tags"}]]}]},
		{"mode":"managed","type":"aws_lb_target_group","name":"root_tags","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/root/3","id":"tg-root-3","name":"root-tg",
				"tags":{"env":"prod","owner_pin":"shh-root-tags"}},
				"sensitive_attributes":[[]]}]},
		{"mode":"managed","type":"aws_lb_target_group","name":"mixed_tags","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/mixed/4","id":"tg-mixed-4","name":"mixed-tg",
				"tags":{"env":"prod","owner_pin":"shh-mixed-tags"}},
				"sensitive_attributes":[[{"type":"get_attr","value":"tags"},{"type":"index","value":{"value":"owner_pin","type":"string"}}],[{"type":"get_attr","value":"tags"}]]}]},
		{"mode":"managed","type":"aws_lb_target_group","name":"nonstring_index_tags","provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances":[{"attributes":{"arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/nonstring/5","id":"tg-nonstring-5","name":"nonstring-tg",
				"tags":{"env":"prod","owner_pin":"shh-nonstring-tags"}},
				"sensitive_attributes":[[{"type":"get_attr","value":"tags"},{"type":"index","value":{"value":true,"type":"bool"}}]]}]}
	]}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://state-bucket/tag-member/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	rawAll, _ := json.Marshal(res.Facts)
	for _, secret := range []string{"shh-owner-pin-secret", "shh-dot-tag-secret", "shh-owner-pin-all", "shh-direct-tags", "shh-root-tags", "shh-mixed-tags", "shh-nonstring-tags", "owner_pin", "app.k8s/secret"} {
		if strings.Contains(string(rawAll), secret) {
			t.Fatalf("emitted facts leaked sensitive tag data %q: %s", secret, rawAll)
		}
	}

	tagsByAddr := map[string][]map[string]any{}
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind == FactKindStateResource && fact.Payload["address"] == "aws_lb_target_group.member_sens" {
			attrs := fact.Payload["attributes"].(map[string]any)
			if _, hasTags := attrs["tags"]; hasTags {
				t.Fatalf("member_sens leaked tags into attributes: %#v", attrs)
			}
		}
		if fact.Kind == FactKindStateTagObservation {
			addr := fact.Payload["resource_address"].(string)
			tagsByAddr[addr] = append(tagsByAddr[addr], fact.Payload)
		}
	}

	envHash := tagKeyHash("env")
	memberTags := tagsByAddr["aws_lb_target_group.member_sens"]
	if len(memberTags) != 2 {
		t.Fatalf("member_sens tag observations = %d (%#v), want 2 (tags.env + tags_all.env)", len(memberTags), memberTags)
	}
	sources := map[string]bool{}
	for _, payload := range memberTags {
		if payload["tag_key_hash"] != envHash {
			t.Fatalf("member_sens emitted non-env tag observation: %#v", payload)
		}
		sources[payload["tag_source"].(string)] = true
	}
	if !sources["tags"] || !sources["tags_all"] {
		t.Fatalf("member_sens tag sources = %v, want both tags and tags_all", sources)
	}
	for _, suppressed := range []string{"aws_lb_target_group.direct_tags", "aws_lb_target_group.root_tags", "aws_lb_target_group.mixed_tags", "aws_lb_target_group.nonstring_index_tags"} {
		if got := tagsByAddr[suppressed]; len(got) != 0 {
			t.Fatalf("%s emitted tag observations = %#v, want none", suppressed, got)
		}
	}
	sensSet, err := readSensitiveAttributes(json.NewDecoder(strings.NewReader(`[[{"type":"get_attr","value":"tags"},{"type":"index","value":{"value":"owner_pin","type":"string"}}]]`)))
	if err != nil || !sensSet.IsSensitive("tags") || sensSet.IsDirectOrRootSensitive("tags") || !sensSet.IsMapMemberSensitive("tags", "owner_pin") || sensSet.IsMapMemberSensitive("tags", "env") {
		t.Fatalf("readSensitiveAttributes member sensitivity contract violated: err=%v set=%+v", err, sensSet)
	}
}
