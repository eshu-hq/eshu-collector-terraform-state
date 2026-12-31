// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

const (
	producerFixturePath    = "testdata/contract-fixture.json"
	producerFixturePinPath = "testdata/contract-fixture.pin.json"
)

// TestProducerFixtureConformance runs real CollectLive over a deterministic
// local HTTP S3 server across all 9 declared Terraform state fact kinds,
// verifies two-run determinism, manifest/contract/schema conformance, and
// share-safety via conformance.VerifyProducerFixture, and pins the canonical
// artifact and SHA-256 metadata in testdata/.
func TestProducerFixtureConformance(t *testing.T) {
	manifest := loadManifest(t)
	schemas := fixturePackPayloadSchemas(t, manifest)
	coreFacts, reserved := coreTestAuthorization(t)
	contract := Contract()

	body := mustReadFixture(t, "complete.json")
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
	redactionKey, err := NewRedactionKey([]byte("terraform-state-producer-fixture-key-v1"))
	if err != nil {
		t.Fatalf("NewRedactionKey error = %v", err)
	}

	collectFn := func() (sdk.Result, error) {
		result, err := CollectLive(context.Background(), testClaim(), live, s3TestReader(server), CollectOptions{
			ObservedAt:   testObservedAt(),
			RedactionKey: redactionKey,
		})
		if err != nil {
			return sdk.Result{}, err
		}
		if result.State != sdk.ResultComplete {
			return sdk.Result{}, fmt.Errorf("CollectLive state = %q, want %q", result.State, sdk.ResultComplete)
		}
		for i := range result.Statuses {
			if result.Statuses[i].SourceLatencyMS < 0 {
				return sdk.Result{}, fmt.Errorf("statuses[%d].SourceLatencyMS = %d, want >= 0", i, result.Statuses[i].SourceLatencyMS)
			}
			result.Statuses[i].SourceLatencyMS = 0
		}
		return result, nil
	}

	baseOpts := conformance.ProducerFixtureOptions{
		PayloadSchemas:          schemas,
		Contract:                &contract,
		Manifest:                &manifest,
		CoreFacts:               coreFacts,
		ReservedFactKinds:       reserved,
		HostRewrites:            map[string]string{server.URL: "https://terraform-state.example.test"},
		EnforcePlaceholderHosts: true,
	}

	if os.Getenv("ESHU_UPDATE_PRODUCER_FIXTURE") == "1" {
		artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
			ProducerFixtureOptions: baseOpts,
			Collect:                collectFn,
		})
		if err != nil {
			t.Fatalf("VerifyProducerFixture(update) error = %v", err)
		}
		assertDeclaredKindsCovered(t, manifest, artifact.FactKinds)
		writeProducerFixtureFiles(t, artifact)
		return
	}

	committedJSON, err := os.ReadFile(producerFixturePath)
	if err != nil {
		t.Fatalf("read %s: %v (run with ESHU_UPDATE_PRODUCER_FIXTURE=1 to generate)", producerFixturePath, err)
	}
	pinRaw, err := os.ReadFile(producerFixturePinPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with ESHU_UPDATE_PRODUCER_FIXTURE=1 to generate)", producerFixturePinPath, err)
	}
	var pin conformance.ProducerFixturePin
	if err := json.Unmarshal(pinRaw, &pin); err != nil {
		t.Fatalf("unmarshal %s: %v", producerFixturePinPath, err)
	}
	if pin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin.schema_version = %q, want %q", pin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}
	if pin.FixturePath != producerFixturePath {
		t.Fatalf("pin.fixture_path = %q, want %q", pin.FixturePath, producerFixturePath)
	}

	artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: baseOpts,
		Collect:                collectFn,
		CommittedJSON:          committedJSON,
		CommittedSHA256:        pin.SHA256,
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture() error = %v", err)
	}
	assertDeclaredKindsCovered(t, manifest, artifact.FactKinds)

	if pin.FactCount != artifact.FactCount {
		t.Fatalf("pin.fact_count = %d, want %d", pin.FactCount, artifact.FactCount)
	}
	if !slices.Equal(pin.FactKinds, artifact.FactKinds) {
		t.Fatalf("pin.fact_kinds = %v, want %v", pin.FactKinds, artifact.FactKinds)
	}
	if pin.SHA256 != artifact.SHA256 {
		t.Fatalf("pin.sha256 = %q, want %q", pin.SHA256, artifact.SHA256)
	}
}

func assertDeclaredKindsCovered(t *testing.T, manifest conformance.Manifest, emitted []string) {
	t.Helper()
	want := make([]string, 0, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		want = append(want, family.Kind)
	}
	slices.Sort(want)
	if !slices.Equal(emitted, want) {
		t.Fatalf("emitted fact kinds = %v, want all declared kinds %v", emitted, want)
	}
}

func writeProducerFixtureFiles(t *testing.T, artifact conformance.ProducerFixtureArtifact) {
	t.Helper()
	if err := os.WriteFile(producerFixturePath, artifact.CanonicalJSON, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePath, err)
	}
	pinBytes, err := json.MarshalIndent(artifact.Pin(producerFixturePath), "", "  ")
	if err != nil {
		t.Fatalf("marshal pin: %v", err)
	}
	pinBytes = append(pinBytes, '\n')
	if err := os.WriteFile(producerFixturePinPath, pinBytes, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePinPath, err)
	}
}
