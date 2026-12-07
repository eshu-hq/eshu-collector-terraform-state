// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

const liveStateFixture = `{
	"format_version": "1.0",
	"terraform_version": "1.9.8",
	"serial": 17,
	"lineage": "lin-123",
	"resources": [
		{
			"mode": "managed",
			"type": "aws_s3_bucket",
			"name": "state",
			"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances": [{
				"attributes": {
					"arn": "arn:aws:s3:::bg-ops-qa-terraform-state",
					"bucket": "bg-ops-qa-terraform-state",
					"acl": "private",
					"secret_token": "hunter2"
				}
			}]
		},
		{
			"mode": "data",
			"type": "aws_ami",
			"name": "base",
			"module": "module.vpc",
			"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
			"instances": [{"attributes": {"id": "ami-12345", "name": "base-ami"}}]
		}
	],
	"outputs": {"db_password": {"value": "hunter3", "sensitive": true}}
}`

// TestCollectRedactsSecretsAndPreservesJoinKeys proves streaming collection
// emits schema-covered attributes, preserves arn/id/name join keys, redacts
// unknown scalars without leaking secrets, and fails on malformed JSON.
func TestCollectRedactsSecretsAndPreservesJoinKeys(t *testing.T) {
	t.Parallel()

	result, err := Collect(liveTestClaim(), strings.NewReader(liveStateFixture), CollectOptions{
		ObservedAt:  time.Now().UTC(),
		SourceURI:   "s3://b/k",
		BackendKind: BackendS3,
		Locator:     "s3://b/k",
	})
	if err != nil {
		t.Fatalf("Collect error = %v", err)
	}
	assertHostAccepts(t, result)

	for _, fact := range result.Facts {
		encoded, err := json.Marshal(fact.Payload)
		if err != nil {
			t.Fatalf("json.Marshal error = %v", err)
		}
		for _, secret := range []string{"hunter2", "hunter3", "secret_token"} {
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("fact payload %q leaks %q: %s", fact.Kind, secret, encoded)
			}
		}
	}

	byAddress := map[string]map[string]any{}
	for _, fact := range result.Facts {
		if fact.Kind == FactKindStateResource {
			byAddress[fact.Payload["address"].(string)] = fact.Payload
		}
	}
	managedAttrs := byAddress["aws_s3_bucket.state"]["attributes"].(map[string]any)
	if managedAttrs["acl"] != "private" {
		t.Fatalf("managed attributes[acl] = %#v, want private", managedAttrs["acl"])
	}
	if managedAttrs["arn"] != "arn:aws:s3:::bg-ops-qa-terraform-state" {
		t.Fatalf("managed attributes[arn] = %#v, want raw arn", managedAttrs["arn"])
	}
	if !IsRedactedValue(managedAttrs["bucket"]) {
		t.Fatalf("managed attributes[bucket] = %#v, want redacted marker", managedAttrs["bucket"])
	}
	dataAttrs := byAddress["module.vpc.data.aws_ami.base"]["attributes"].(map[string]any)
	if dataAttrs["id"] != "ami-12345" || dataAttrs["name"] != "base-ami" {
		t.Fatalf("data attributes = %#v, want raw id and name", dataAttrs)
	}

	if _, err := Collect(liveTestClaim(), strings.NewReader("{nope"), CollectOptions{
		ObservedAt: time.Now().UTC(),
		SourceURI:  "s3://b/k",
	}); err == nil {
		t.Fatal("Collect(invalid JSON) error = nil, want failure")
	}
}

// TestCollectStampsLineageSerialHint proves a single-state complete result
// carries the `lineage=<uuid> serial=<n>` freshness shape required by the host.
func TestCollectStampsLineageSerialHint(t *testing.T) {
	t.Parallel()

	state := `{"serial": 17, "lineage": "lin-123", "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "one", "instances": [{}]}]}`
	result, err := Collect(liveTestClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt: time.Now().UTC(),
		SourceURI:  "s3://b/k",
	})
	if err != nil {
		t.Fatalf("Collect error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	if want := "lineage=lin-123 serial=17"; result.Generation.FreshnessHint != want {
		t.Fatalf("FreshnessHint = %q, want %q", result.Generation.FreshnessHint, want)
	}
}
