// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
)

// fixturePackPayloadSchemas loads the pinned JSON Schema for every fact family
// declared in manifest.yaml via its payloadSchemaRef.
func fixturePackPayloadSchemas(t *testing.T, manifest conformance.Manifest) map[string]json.RawMessage {
	t.Helper()

	schemas := make(map[string]json.RawMessage, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		if strings.TrimSpace(family.PayloadSchemaRef) == "" {
			t.Fatalf("manifest emittedFacts[%q] missing payloadSchemaRef", family.Kind)
		}
		schema, ok := fixturepack.SchemaFor(family.PayloadSchemaRef)
		if !ok {
			t.Fatalf("pinned fixture pack ships no schema for %q (kind %q)", family.PayloadSchemaRef, family.Kind)
		}
		schemas[family.Kind] = schema
	}
	return schemas
}

// collectLiveFromHTTPServer serves fixture bytes from a deterministic local
// httptest.NewServer over the real HTTPS3Reader path and runs CollectLive.
func collectLiveFromHTTPServer(t *testing.T, fixture string) sdk.Result {
	t.Helper()

	body := mustReadFixture(t, fixture)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("list-type") == "2" {
			writer.Header().Set("Content-Type", "application/xml")
			_, _ = writer.Write([]byte(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Contents><Key>env/terraform.tfstate</Key></Contents><IsTruncated>false</IsTruncated></ListBucketResult>`))
			return
		}
		if request.URL.Path != "/env/terraform.tfstate" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("ETag", `"conformance-etag-1"`)
		_, _ = writer.Write(body)
	}))
	t.Cleanup(server.Close)

	live, err := ParseLiveConfig(opsQALiveConfig())
	if err != nil {
		t.Fatalf("ParseLiveConfig error = %v", err)
	}
	result, err := CollectLive(context.Background(), testClaim(), live, s3TestReader(server), CollectOptions{
		ObservedAt: testObservedAt(),
	})
	if err != nil {
		t.Fatalf("CollectLive(HTTP) error = %v", err)
	}
	return result
}

// TestPinnedFixturePackPassesConformance proves real CollectLive output over a
// deterministic local HTTP server covers all 9 declared fact kinds and passes
// conformance.Run(ModeFixture) against pinned fixturepack schemas, while an
// invalid payload for each declared kind fails closed with
// payload_schema_invalid.
func TestPinnedFixturePackPassesConformance(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	schemas := fixturePackPayloadSchemas(t, manifest)
	coreFacts, reserved := coreTestAuthorization(t)

	result := collectLiveFromHTTPServer(t, "complete.json")
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{result},
		Mode:              conformance.ModeFixture,
		PayloadSchemas:    schemas,
		CoreFacts:         coreFacts,
		ReservedFactKinds: reserved,
	})
	if !report.OK() {
		t.Fatalf("live HTTP conformance findings = %#v, want passed", report.Findings)
	}

	seen := make(map[string]int, len(manifest.Spec.EmittedFacts))
	for _, fact := range result.Facts {
		seen[fact.Kind]++
	}
	for _, family := range manifest.Spec.EmittedFacts {
		if seen[family.Kind] == 0 {
			t.Fatalf("live HTTP fixture omitted declared fact kind %q (emitted=%v)", family.Kind, seen)
		}
	}

	for _, family := range manifest.Spec.EmittedFacts {
		invalidPayload, ok := fixturepack.InvalidPayload(family.PayloadSchemaRef)
		if !ok {
			t.Fatalf("pinned fixture pack ships no invalid payload for %q", family.PayloadSchemaRef)
		}
		invalidResult := sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultComplete,
			Claim:           testClaim(),
			Generation:      sdk.Generation{ID: "generation-1", ObservedAt: testObservedAt()},
			Facts: []sdk.Fact{{
				Kind:             family.Kind,
				SchemaVersion:    "1.0.0",
				StableKey:        "tfstate:invalid:" + family.Kind,
				SourceConfidence: sdk.SourceConfidenceObserved,
				ObservedAt:       testObservedAt(),
				SourceRef: sdk.SourceRef{
					SourceSystem: SourceSystem,
					ScopeID:      testClaim().Scope.ID,
					GenerationID: "generation-1",
					FactKey:      "tfstate:invalid:" + family.Kind,
					URI:          "https://example.invalid/source/terraform-state#invalid",
					RecordID:     "invalid-" + family.Kind,
				},
				Payload: invalidPayload,
			}},
		}
		negReport := conformance.Run(conformance.Request{
			Manifest:          manifest,
			Fixtures:          []sdk.Result{invalidResult},
			Mode:              conformance.ModeFixture,
			PayloadSchemas:    schemas,
			CoreFacts:         coreFacts,
			ReservedFactKinds: reserved,
		})
		if negReport.OK() {
			t.Fatalf("invalid payload for %q: report OK = true, want failed closed", family.Kind)
		}
		if !hasFinding(negReport, conformance.FindingPayloadSchemaInvalid) {
			t.Fatalf("invalid payload for %q: findings = %#v, want payload_schema_invalid", family.Kind, negReport.Findings)
		}
	}
}
