// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

func testParseOptions(t *testing.T, source StateKey, sensitiveKeys []string, resolver ProviderSchemaResolver) ParseOptions {
	t.Helper()
	key, err := NewRedactionKey([]byte("unit-test-redaction-key"))
	if err != nil {
		t.Fatalf("NewRedactionKey() error = %v", err)
	}
	if len(sensitiveKeys) == 0 {
		sensitiveKeys = DefaultRedactionSensitiveKeys
	}
	rules, err := NewRedactionRuleSet("test-v1", sensitiveKeys)
	if err != nil {
		t.Fatalf("NewRedactionRuleSet() error = %v", err)
	}
	return ParseOptions{
		Claim:          testClaim(),
		Source:         source,
		ObservedAt:     testObservedAt(),
		RedactionKey:   key,
		RedactionRules: rules,
		SchemaResolver: resolver,
	}
}

// TestScopeLocatorHashVersionAgnosticAlignment proves terraform_state_snapshot
// and incident_routing payloads emit backend_kind and version-agnostic
// ScopeLocatorHash identical across S3 object versions and aligned with
// scope.NewTerraformStateSnapshotScope.
func TestScopeLocatorHashVersionAgnosticAlignment(t *testing.T) {
	t.Parallel()

	locator := "s3://prod-state/services/api/terraform.tfstate"
	rawExpected := sha256.Sum256([]byte("s3\x00" + locator))
	wantHash := hex.EncodeToString(rawExpected[:])

	if got := ScopeLocatorHash("  S3 ", "  "+locator+"  "); got != wantHash {
		t.Fatalf("ScopeLocatorHash = %q, want %q", got, wantHash)
	}

	v1 := StateKey{BackendKind: BackendS3, Locator: locator, VersionID: "ver-1"}
	v2 := StateKey{BackendKind: BackendS3, Locator: locator, VersionID: "ver-2"}
	if LocatorHash(v1) == LocatorHash(v2) {
		t.Fatal("per-version LocatorHash unexpectedly collided across different VersionIDs")
	}

	state := `{
		"format_version":"1.0",
		"terraform_version":"1.9.8",
		"serial":7,
		"lineage":"lin-align",
		"resources":[{
			"mode":"managed",
			"type":"pagerduty_service",
			"name":"alerts",
			"provider":"provider[\"registry.terraform.io/pagerduty/pagerduty\"]",
			"instances":[{"attributes":{"id":"PSVC1","name":"alerts"}}]
		}]
	}`

	res1, err := Parse(context.Background(), strings.NewReader(state), testParseOptions(t, v1, nil, NewDriftAllowlistSchemaResolver()))
	if err != nil {
		t.Fatalf("Parse(v1) error = %v", err)
	}
	res2, err := Parse(context.Background(), strings.NewReader(state), testParseOptions(t, v2, nil, NewDriftAllowlistSchemaResolver()))
	if err != nil {
		t.Fatalf("Parse(v2) error = %v", err)
	}

	for _, facts := range [][]sdk.Fact{res1.Facts, res2.Facts} {
		var sawSnap, sawPD bool
		for _, fact := range facts {
			switch fact.Kind {
			case FactKindStateSnapshot:
				sawSnap = true
				if fact.Payload["backend_kind"] != "s3" || fact.Payload["locator_hash"] != wantHash {
					t.Fatalf("snapshot = (%v, %v), want (s3, %s)", fact.Payload["backend_kind"], fact.Payload["locator_hash"], wantHash)
				}
			case FactKindIncidentAppliedPagerDutyResource:
				sawPD = true
				if fact.Payload["backend_kind"] != "s3" || fact.Payload["locator_hash"] != wantHash {
					t.Fatalf("incident routing = (%v, %v), want (s3, %s)", fact.Payload["backend_kind"], fact.Payload["locator_hash"], wantHash)
				}
			}
		}
		if !sawSnap || !sawPD {
			t.Fatalf("missing snapshot (%v) or pagerduty (%v) fact", sawSnap, sawPD)
		}
	}
}

// TestMultiInstanceCountAndForEachPreservation proves count, for_each, and
// indexless multi-instance resources emit distinct facts for every instance
// instead of collapsing to the first instance.
func TestMultiInstanceCountAndForEachPreservation(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version":"1.0",
		"terraform_version":"1.9.8",
		"serial":22,
		"lineage":"lin-multi",
		"resources":[
			{
				"mode":"managed",
				"type":"aws_instance",
				"name":"workers",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[
					{"index_key":0,"attributes":{"arn":"arn:aws:ec2:us-east-1:123456789012:instance/i-000","id":"i-000","ami":"ami-000"}},
					{"index_key":1,"attributes":{"arn":"arn:aws:ec2:us-east-1:123456789012:instance/i-001","id":"i-001","ami":"ami-001"}}
				]
			},
			{
				"mode":"managed",
				"type":"aws_ecs_service",
				"name":"tenants",
				"module":"module.app",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[
					{"index_key":"tenant-alpha@example.com","attributes":{"id":"svc-a","name":"alpha","cluster":"cluster-a"}},
					{"index_key":"tenant-beta@example.com","attributes":{"id":"svc-b","name":"beta","cluster":"cluster-b"}}
				]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/multi/terraform.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	resources := map[string]map[string]any{}
	modules := 0
	bindings := 0
	for _, fact := range res.Facts {
		switch fact.Kind {
		case FactKindStateResource:
			addr := fact.Payload["address"].(string)
			resources[addr] = fact.Payload["attributes"].(map[string]any)
		case FactKindStateModule:
			modules++
		case FactKindStateProviderBinding:
			bindings++
		}
	}
	if len(resources) != 4 {
		t.Fatalf("resource count = %d, want 4 distinct instances (%v)", len(resources), resources)
	}
	if modules != 2 {
		t.Fatalf("module count = %d, want 2 module observations for the 2 for_each instances", modules)
	}
	if bindings != 4 {
		t.Fatalf("provider binding count = %d, want 4", bindings)
	}

	raw, _ := json.Marshal(res.Facts)
	for _, leaked := range []string{"tenant-alpha@example.com", "tenant-beta@example.com"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("emitted facts leak raw for_each index key %q", leaked)
		}
	}
	seenIDs := map[string]bool{}
	for _, attrs := range resources {
		id, _ := attrs["id"].(string)
		seenIDs[id] = true
	}
	for _, wantID := range []string{"i-000", "i-001", "svc-a", "svc-b"} {
		if !seenIDs[wantID] {
			t.Fatalf("missing multi-instance id %q in %v (collapsed to first instance?)", wantID, seenIDs)
		}
	}
}

// TestIdentityJoinKeyAndECSClusterExemptions proves attributes.arn, id, name,
// self_link, and ECS attributes.cluster survive unknown schemas raw, while
// non-ECS cluster, other unknown scalars, and operator-configured keys fail closed.
func TestIdentityJoinKeyAndECSClusterExemptions(t *testing.T) {
	t.Parallel()

	state := `{
		"serial":5,
		"lineage":"lin-exempt",
		"resources":[
			{
				"mode":"managed",
				"type":"aws_ecs_service",
				"name":"api",
				"instances":[{
					"attributes":{
						"arn":"arn:aws:ecs:us-east-1:123456789012:service/prod/api",
						"id":"ecs-api",
						"name":"api",
						"cluster":"arn:aws:ecs:us-east-1:123456789012:cluster/prod",
						"desired_count":2,
						"account_id":"123456789012",
						"region":"us-east-1"
					}
				}]
			},
			{
				"mode":"managed",
				"type":"acme_widget",
				"name":"w",
				"instances":[{
					"attributes":{
						"arn":"arn:aws:acme:us-east-1:123456789012:widget/w",
						"id":"w-1",
						"name":"widget-name",
						"self_link":"https://acme.example/w/1",
						"cluster":"non-ecs-cluster-secret",
						"secret_token":"tok-abc"
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:     testObservedAt(),
		SourceURI:      "s3://b/exempt.tfstate",
		SchemaResolver: NewDriftAllowlistSchemaResolver(),
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	byType := map[string]map[string]any{}
	var ecsFact *sdk.Fact
	for i := range res.Facts {
		fact := &res.Facts[i]
		if fact.Kind == FactKindStateResource {
			byType[fact.Payload["type"].(string)] = fact.Payload["attributes"].(map[string]any)
			if fact.Payload["type"] == "aws_ecs_service" {
				ecsFact = fact
			}
		}
	}
	if ecsFact == nil {
		t.Fatal("missing aws_ecs_service resource fact")
	}
	ecsAnchors := anchorKindsOf(ecsFact)
	for _, wantKind := range []string{"arn", "id", "name"} {
		if ecsAnchors[wantKind] == "" {
			t.Fatalf("aws_ecs_service correlation_anchors missing %q: %v", wantKind, ecsAnchors)
		}
	}
	for _, hiddenKind := range []string{"account_id", "region"} {
		if ecsAnchors[hiddenKind] != "" {
			t.Fatalf("aws_ecs_service correlation_anchors unexpectedly included uncovered %q: %v", hiddenKind, ecsAnchors)
		}
	}

	ecsAttrs := byType["aws_ecs_service"]
	if ecsAttrs["arn"] != "arn:aws:ecs:us-east-1:123456789012:service/prod/api" ||
		ecsAttrs["id"] != "ecs-api" ||
		ecsAttrs["name"] != "api" ||
		ecsAttrs["cluster"] != "arn:aws:ecs:us-east-1:123456789012:cluster/prod" {
		t.Fatalf("ECS identity/cluster exemption missing: %#v", ecsAttrs)
	}
	for _, hidden := range []string{"desired_count", "account_id", "region"} {
		if !IsRedactedValue(ecsAttrs[hidden]) {
			t.Fatalf("ECS %q = %#v, want redacted marker", hidden, ecsAttrs[hidden])
		}
	}

	acmeAttrs := byType["acme_widget"]
	if acmeAttrs["self_link"] != "https://acme.example/w/1" || acmeAttrs["name"] != "widget-name" {
		t.Fatalf("acme join keys = %#v, want raw self_link and name", acmeAttrs)
	}
	if !IsRedactedValue(acmeAttrs["cluster"]) {
		t.Fatalf("non-ECS cluster = %#v, want redacted marker", acmeAttrs["cluster"])
	}
	if _, hasSecretKey := acmeAttrs["secret_token"]; hasSecretKey {
		t.Fatalf("sensitive key secret_token remained in attributes map: %#v", acmeAttrs)
	}

	// Operator explicit sensitive key overrides exemption.
	opts := testParseOptions(t, StateKey{BackendKind: BackendS3, Locator: "s3://b/exempt.tfstate"}, []string{"password", "arn", "cluster"}, NewDriftAllowlistSchemaResolver())
	override, err := Parse(context.Background(), strings.NewReader(state), opts)
	if err != nil {
		t.Fatalf("Parse(override) error = %v", err)
	}
	for i := range override.Facts {
		fact := &override.Facts[i]
		if fact.Kind == FactKindStateResource && fact.Payload["type"] == "aws_ecs_service" {
			attrs := fact.Payload["attributes"].(map[string]any)
			if !IsRedactedValue(attrs["arn"]) || !IsRedactedValue(attrs["cluster"]) {
				t.Fatalf("operator sensitive keys did not outrank exemption: %#v", attrs)
			}
			if attrs["id"] != "ecs-api" {
				t.Fatalf("unlisted join key id redacted unexpectedly: %#v", attrs["id"])
			}
			overrideAnchors := anchorKindsOf(fact)
			if overrideAnchors["arn"] != "" {
				t.Fatalf("operator sensitive key arn still emitted correlation anchor: %v", overrideAnchors)
			}
			if overrideAnchors["id"] == "" || overrideAnchors["name"] == "" {
				t.Fatalf("non-sensitive id/name anchors missing after override: %v", overrideAnchors)
			}
		}
	}
}

// TestPagerDutyAndAlertRouteConformToSDK proves PagerDuty secrets and alert
// route redactions pass both sdk.Validator and JSON Schemas without leaking keys.
func TestPagerDutyAndAlertRouteConformToSDK(t *testing.T) {
	t.Parallel()

	state := `{
		"serial":4,
		"lineage":"lin-pd",
		"resources":[
			{
				"mode":"managed",
				"type":"pagerduty_webhook_subscription",
				"name":"wh",
				"provider":"provider[\"registry.terraform.io/pagerduty/pagerduty\"]",
				"instances":[{
					"attributes":{
						"id":"PWH1",
						"name":"wh-sub",
						"webhook_secret":"whsec-plain-123",
						"secret":"sec-plain-456",
						"config":"{\"header\":\"secret\"}"
					}
				}]
			},
			{
				"mode":"managed",
				"type":"pagerduty_user",
				"name":"unsupported",
				"provider":"provider[\"registry.terraform.io/pagerduty/pagerduty\"]",
				"instances":[{"attributes":{"id":"PUSR1","email":"user@example.com"}}]
			},
			{
				"mode":"managed",
				"type":"aws_sns_topic_subscription",
				"name":"pagerduty_sub",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[{
					"attributes":{
						"arn":"arn:aws:sns:us-east-1:123456789012:pagerduty:sub1",
						"endpoint":"https://events.pagerduty.com/integration/xyz/enqueue"
					}
				}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/pd.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	raw, _ := json.Marshal(res.Facts)
	for _, secret := range []string{"whsec-plain-123", "sec-plain-456", "events.pagerduty.com/integration/xyz", "user@example.com"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("PagerDuty output leaks secret %q: %s", secret, raw)
		}
	}

	var sawPD, sawRoute, sawUnsupportedWarn bool
	for _, fact := range res.Facts {
		switch fact.Kind {
		case FactKindIncidentAppliedPagerDutyResource:
			sawPD = true
			if fact.Payload["redaction_state"] != "redacted" {
				t.Fatalf("pagerduty redaction_state = %v, want redacted", fact.Payload["redaction_state"])
			}
		case FactKindIncidentAppliedAlertRoute:
			sawRoute = true
			if fact.Payload["endpoint_redacted"] != true {
				t.Fatalf("alert route endpoint_redacted = %v, want true", fact.Payload["endpoint_redacted"])
			}
		case FactKindStateWarning:
			if fact.Payload["warning_kind"] == "unsupported_pagerduty_resource" {
				sawUnsupportedWarn = true
			}
		case "incident_routing.coverage_warning":
			t.Fatal("emitted forbidden incident_routing.coverage_warning")
		}
	}
	if !sawPD || !sawRoute || !sawUnsupportedWarn {
		t.Fatalf("missing expected facts: pd=%v route=%v unsupportedWarn=%v", sawPD, sawRoute, sawUnsupportedWarn)
	}
}

// TestMalformedStateRejected proves truncated, trailing-garbage, non-object,
// blank-lineage, negative-serial, and malformed resource inputs fail closed.
func TestMalformedStateRejected(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"empty":          "",
		"null":           "null",
		"array root":     "[]",
		"truncated":      `{"serial":1,"lineage":"lin","resources":[`,
		"trailing":       `{"serial":1,"lineage":"lin","resources":[]} trailing`,
		"blank lineage":  `{"serial":1,"lineage":"","resources":[]}`,
		"missing line":   `{"serial":1,"resources":[]}`,
		"neg serial":     `{"serial":-1,"lineage":"lin","resources":[]}`,
		"bad serial":     `{"serial":"oops","lineage":"lin","resources":[]}`,
		"bad mode":       `{"serial":1,"lineage":"lin","resources":[{"mode":"invalid","type":"aws_s3_bucket","name":"b","instances":[]}]}`,
		"blank type":     `{"serial":1,"lineage":"lin","resources":[{"mode":"managed","type":"","name":"b","instances":[]}]}`,
		"blank name":     `{"serial":1,"lineage":"lin","resources":[{"mode":"managed","type":"aws_s3_bucket","name":"","instances":[]}]}`,
		"null resources": `{"serial":1,"lineage":"lin","resources":null}`,
	}
	for name, body := range cases {
		if _, err := Collect(testClaim(), strings.NewReader(body), CollectOptions{
			ObservedAt: testObservedAt(),
			SourceURI:  "s3://b/bad.tfstate",
		}); err == nil {
			t.Errorf("Collect(%s) error = nil, want rejection", name)
		}
	}

	if _, err := Collect(testClaim(), nil, CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/nil.tfstate",
	}); err == nil {
		t.Fatal("Collect(nil reader) error = nil, want rejection")
	}

	// Verify ValidatePayloadSchemas is callable from conformance harness for partial results.
	if err := conformance.ValidatePayloadSchemas(corePayloadSchemas(t), sdk.Result{State: sdk.ResultComplete}); err != nil {
		t.Fatalf("ValidatePayloadSchemas(empty) error = %v", err)
	}
}
