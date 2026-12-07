// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

var (
	keyedDeposedPattern     = regexp.MustCompile(`\[key:[0-9a-f]{64}:deposed:[0-9a-f]{64}\]$`)
	indexlessDeposedPattern = regexp.MustCompile(`\[deposed:[0-9a-f]{64}\]$`)
	moduleForEachPattern    = regexp.MustCompile(`^module\.tenants\[key:[0-9a-f]{64}\]$`)
	nestedModulePattern     = regexp.MustCompile(`^module\.org\[key:[0-9a-f]{64}\]\.module\.tenants\[key:[0-9a-f]{64}\]$`)
)

// TestParserDeposedInstanceNoCollision proves Terraform state v4 deposed
// instances alongside live instances at the same index_key (and indexless)
// emit distinct non-colliding facts and pass host validation.
func TestParserDeposedInstanceNoCollision(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version":"1.0",
		"terraform_version":"1.9.8",
		"serial":31,
		"lineage":"lin-deposed",
		"resources":[
			{
				"mode":"managed",
				"type":"aws_instance",
				"name":"tenants",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[
					{"index_key":"alpha@example.com","attributes":{"id":"i-live","arn":"arn:aws:ec2:us-east-1:123456789012:instance/i-live"}},
					{"index_key":"alpha@example.com","deposed":"00000001","attributes":{"id":"i-deposed","arn":"arn:aws:ec2:us-east-1:123456789012:instance/i-deposed"}}
				]
			},
			{
				"mode":"managed",
				"type":"aws_s3_bucket",
				"name":"logs",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[
					{"attributes":{"id":"b-live","acl":"private"}},
					{"deposed":"00000002","attributes":{"id":"b-deposed","acl":"public-read"}}
				]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/deposed.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	raw, err := json.Marshal(res.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(res.Facts) error = %v", err)
	}
	for _, secret := range []string{"alpha@example.com", "00000001", "00000002"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("emitted facts leak raw instance key/deposed token %q: %s", secret, raw)
		}
	}

	byID := map[string]string{}
	bindings := 0
	for _, fact := range res.Facts {
		switch fact.Kind {
		case FactKindStateResource:
			addr := fact.Payload["address"].(string)
			attrs := fact.Payload["attributes"].(map[string]any)
			byID[attrs["id"].(string)] = addr
		case FactKindStateProviderBinding:
			bindings++
		}
	}
	if len(byID) != 4 {
		t.Fatalf("resource count = %d, want 4 distinct live+deposed instances (%v)", len(byID), byID)
	}
	if bindings != 4 {
		t.Fatalf("provider binding count = %d, want 4", bindings)
	}
	if !keyedDeposedPattern.MatchString(byID["i-deposed"]) {
		t.Fatalf("keyed deposed address = %q, want [key:<hash>:deposed:<hash>]", byID["i-deposed"])
	}
	if !indexlessDeposedPattern.MatchString(byID["b-deposed"]) {
		t.Fatalf("indexless deposed address = %q, want [deposed:<hash>]", byID["b-deposed"])
	}
	if byID["b-live"] != "aws_s3_bucket.logs" {
		t.Fatalf("indexless live address = %q, want aws_s3_bucket.logs", byID["b-live"])
	}
}

// TestParserNormalizesModuleForEachKeys proves module for_each string keys
// are hashed across every emitted fact kind while plain and numeric count
// module paths remain unchanged.
func TestParserNormalizesModuleForEachKeys(t *testing.T) {
	t.Parallel()

	state := `{
		"format_version":"1.0",
		"terraform_version":"1.9.8",
		"serial":32,
		"lineage":"lin-mod-foreach",
		"resources":[
			{
				"module":"module.tenants[\"tenant-alpha@example.com\"]",
				"mode":"managed",
				"type":"aws_ecs_service",
				"name":"svc",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[{
					"attributes":{
						"id":"svc-alpha",
						"name":"alpha",
						"cluster":"cluster-alpha",
						"tags":{"env":"prod"}
					}
				}]
			},
			{
				"module":"module.tenants[\"tenant-beta@example.com\"]",
				"mode":"managed",
				"type":"aws_ecs_service",
				"name":"svc",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[{
					"attributes":{
						"id":"svc-beta",
						"name":"beta",
						"cluster":"cluster-beta"
					}
				}]
			},
			{
				"module":"module.network.module.vpc",
				"mode":"managed",
				"type":"aws_subnet",
				"name":"sub",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[{"attributes":{"id":"subnet-1"}}]
			},
			{
				"module":"module.counted[0]",
				"mode":"managed",
				"type":"aws_instance",
				"name":"node",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[{"attributes":{"id":"i-count0"}}]
			},
			{
				"module":"module.pd[\"tenant-alpha@example.com\"]",
				"mode":"managed",
				"type":"pagerduty_service",
				"name":"alerts",
				"provider":"provider[\"registry.terraform.io/pagerduty/pagerduty\"]",
				"instances":[{"attributes":{"id":"PSVC1","name":"alerts"}}]
			},
			{
				"module":"module.org[\"org-secret@example.com\"].module.tenants[\"nested@example.com\"]",
				"mode":"managed",
				"type":"aws_s3_bucket",
				"name":"b",
				"provider":"provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances":[{"attributes":{"id":"b-nested"}}]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/module-foreach.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	raw, err := json.Marshal(res.Facts)
	if err != nil {
		t.Fatalf("json.Marshal(res.Facts) error = %v", err)
	}
	for _, leaked := range []string{
		"tenant-alpha@example.com",
		"tenant-beta@example.com",
		"org-secret@example.com",
		"nested@example.com",
	} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("emitted facts leak module for_each key %q: %s", leaked, raw)
		}
	}

	resourcesByID := map[string]sdk.Fact{}
	modulesSeen := map[string]bool{}
	var sawPlainBinding, sawPD bool
	for _, fact := range res.Facts {
		switch fact.Kind {
		case FactKindStateResource:
			attrs := fact.Payload["attributes"].(map[string]any)
			resourcesByID[attrs["id"].(string)] = fact
		case FactKindStateModule:
			modulesSeen[fact.Payload["module_address"].(string)] = true
		case FactKindStateProviderBinding:
			if fact.Payload["resource_address"] == "module.network.module.vpc.aws_subnet.sub" {
				sawPlainBinding = true
			}
		case FactKindIncidentAppliedPagerDutyResource:
			sawPD = true
			if mod := fact.Payload["module_address"].(string); strings.Contains(mod, "tenant-alpha@example.com") {
				t.Fatalf("pagerduty module_address leaked raw key: %q", mod)
			}
		}
	}

	if len(resourcesByID) != 6 {
		t.Fatalf("resource count = %d, want 6 distinct resources (%v)", len(resourcesByID), resourcesByID)
	}
	if !modulesSeen["module.network.module.vpc"] {
		t.Fatalf("plain module path altered: got %v", modulesSeen)
	}
	if !modulesSeen["module.counted[0]"] {
		t.Fatalf("numeric count module path altered: got %v", modulesSeen)
	}
	alphaMod := resourcesByID["svc-alpha"].Payload["module"].(string)
	if !moduleForEachPattern.MatchString(alphaMod) {
		t.Fatalf("alpha module = %q, want module.tenants[key:<hash>]", alphaMod)
	}
	nestedMod := resourcesByID["b-nested"].Payload["module"].(string)
	if !nestedModulePattern.MatchString(nestedMod) {
		t.Fatalf("nested module = %q, want module.org[key:<hash>].module.tenants[key:<hash>]", nestedMod)
	}
	if !sawPlainBinding || !sawPD {
		t.Fatalf("missing plain binding (%v) or pagerduty fact (%v)", sawPlainBinding, sawPD)
	}

	// Verify normalizeModuleAddress edge cases: escaped quotes/brackets,
	// unclosed bracket fail-safe, and idempotency.
	escaped := normalizeModuleAddress(`module.tenants["a]b\"c@example.com"].module.vpc`)
	if strings.Contains(escaped, "example.com") || !strings.HasSuffix(escaped, ".module.vpc") {
		t.Fatalf("escaped module key normalization = %q", escaped)
	}
	if got := normalizeModuleAddress(escaped); got != escaped {
		t.Fatalf("normalizeModuleAddress not idempotent: %q -> %q", escaped, got)
	}
	unclosed := normalizeModuleAddress(`module.tenants["unclosed@example.com`)
	if strings.Contains(unclosed, "example.com") || !strings.Contains(unclosed, "[key:") {
		t.Fatalf("unclosed bracket leaked or did not hash: %q", unclosed)
	}
}

// TestParserDeposedOrderIndependence proves deposed after attributes and
// multiple deposed objects on the same index_key do not collide.
func TestParserDeposedOrderIndependence(t *testing.T) {
	t.Parallel()

	state := `{
		"serial":33,
		"lineage":"lin-dep-order",
		"resources":[{
			"mode":"managed",
			"type":"aws_instance",
			"name":"web",
			"instances":[
				{"attributes":{"id":"i-dep-1"},"deposed":"00000001","index_key":0},
				{"attributes":{"id":"i-dep-2"},"deposed":"00000002","index_key":0},
				{"attributes":{"id":"i-live"},"index_key":0}
			]
		}]
	}`
	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://b/dep-order.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	assertHostAccepts(t, res)

	addrs := map[string]bool{}
	for _, fact := range res.Facts {
		if fact.Kind == FactKindStateResource {
			addrs[fact.Payload["address"].(string)] = true
		}
	}
	if len(addrs) != 3 {
		t.Fatalf("distinct addresses = %d, want 3 (%v)", len(addrs), addrs)
	}
}
