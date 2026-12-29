// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"golang.org/x/oauth2"
)

func TestS3ListKeysSkipsTFLockAndBackupButKeepsCustomNames(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents><Key>prod/network.tflock</Key></Contents>
  <Contents><Key>prod/NETWORK.TFLOCK</Key></Contents>
  <Contents><Key>prod/network.tfstate.backup</Key></Contents>
  <Contents><Key>prod/custom-state-no-ext</Key></Contents>
  <Contents><Key>prod/app.tfstate</Key></Contents>
</ListBucketResult>`))
	}))
	defer server.Close()

	before := SkippedLockfileCount()
	reader := &HTTPS3Reader{
		Getenv: func(k string) string {
			switch k {
			case "AWS_ACCESS_KEY_ID":
				return "AKIAIOSFODNN7EXAMPLE"
			case "AWS_SECRET_ACCESS_KEY":
				return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
			default:
				return ""
			}
		},
		HTTPClient: server.Client(),
		endpoint:   func(bucket, _ string) string { return server.URL + "/" + bucket },
	}
	keys, err := reader.ListKeys(context.Background(), "state-bkt", "us-east-1", "prod/")
	if err != nil {
		t.Fatalf("ListKeys() error = %v", err)
	}
	if len(keys) != 2 || keys[0] != "prod/custom-state-no-ext" || keys[1] != "prod/app.tfstate" {
		t.Fatalf("ListKeys() = %v, want [prod/custom-state-no-ext prod/app.tfstate]", keys)
	}
	if after := SkippedLockfileCount(); after < before+3 {
		t.Fatalf("SkippedLockfileCount() delta = %d, want >= 3", after-before)
	}
}

type captureSlogRecord struct {
	level slog.Level
	msg   string
	attrs map[string]any
}

type captureSlogHandler struct {
	mu      sync.Mutex
	records []captureSlogRecord
}

func (h *captureSlogHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureSlogHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	attrs := map[string]any{}
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.records = append(h.records, captureSlogRecord{level: r.Level, msg: r.Message, attrs: attrs})
	return nil
}

func (h *captureSlogHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureSlogHandler) WithGroup(_ string) slog.Handler      { return h }

func TestSkippedLockAndBackupKeysEmitStructuredDebugLogWithoutLeakingNames(t *testing.T) {
	defaultHandler := &captureSlogHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(defaultHandler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	handler := &captureSlogHandler{}
	ctx := WithLogger(context.Background(), slog.New(handler))

	s3Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>secret-s3-key.tflock</Key></Contents><Contents><Key>secret-s3-key.tfstate.backup</Key></Contents><Contents><Key>ok.tfstate</Key></Contents></ListBucketResult>`))
	}))
	defer s3Server.Close()
	s3Reader := &HTTPS3Reader{
		Getenv: func(k string) string {
			if k == "AWS_ACCESS_KEY_ID" {
				return "AKIAIOSFODNN7EXAMPLE"
			}
			if k == "AWS_SECRET_ACCESS_KEY" {
				return "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
			}
			return ""
		},
		HTTPClient: s3Server.Client(),
		endpoint:   func(bucket, _ string) string { return s3Server.URL + "/" + bucket },
	}
	if _, err := s3Reader.ListKeys(ctx, "secret-s3-bucket", "us-east-1", "prod/"); err != nil {
		t.Fatalf("s3 ListKeys() error = %v", err)
	}

	gcsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"name":"secret-gcs-key.tflock"},{"name":"ok.tfstate"}]}`))
	}))
	defer gcsServer.Close()
	gcsReader, err := NewHTTPGCSReader(func(k string) string {
		if k == GCSEndpointEnv {
			return gcsServer.URL
		}
		return ""
	}, gcsServer.Client())
	if err != nil {
		t.Fatalf("NewHTTPGCSReader() error = %v", err)
	}
	gcsReader.TokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})
	if _, err := gcsReader.ListCandidates(ctx, DiscoveryBackendFilter{BackendKind: BackendGCS, Bucket: "secret-gcs-bucket"}); err != nil {
		t.Fatalf("gcs ListCandidates() error = %v", err)
	}

	azServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<EnumerationResults><Blobs><Blob><Name>secret-az-key.tfstate.backup</Name></Blob><Blob><Name>ok.tfstate</Name></Blob></Blobs></EnumerationResults>`))
	}))
	defer azServer.Close()
	azReader, err := NewHTTPAzureRMReader(func(k string) string {
		if k == AzureBlobEndpointEnv {
			return azServer.URL
		}
		return ""
	}, azServer.Client())
	if err != nil {
		t.Fatalf("NewHTTPAzureRMReader() error = %v", err)
	}
	azReader.Credential = &staticAzureCredential{token: "tok"}
	if _, err := azReader.ListCandidates(ctx, DiscoveryBackendFilter{
		BackendKind:        BackendAzureRM,
		StorageAccountName: "secretazacct01",
		ContainerName:      "secretazcontainer",
	}); err != nil {
		t.Fatalf("azurerm ListCandidates() error = %v", err)
	}

	if len(defaultHandler.records) != 0 {
		t.Fatalf("slog.Default() received %d unexpected records: %+v", len(defaultHandler.records), defaultHandler.records)
	}

	gotCounts := map[string]int64{}
	for _, rec := range handler.records {
		if rec.level != slog.LevelDebug {
			continue
		}
		raw, _ := json.Marshal(rec.attrs)
		line := rec.msg + " " + string(raw)
		for _, forbidden := range []string{
			"secret-s3-bucket", "secret-s3-key",
			"secret-gcs-bucket", "secret-gcs-key",
			"secretazacct01", "secretazcontainer", "secret-az-key",
		} {
			if strings.Contains(line, forbidden) {
				t.Fatalf("debug log leaked sensitive name %q: %s", forbidden, line)
			}
		}
		if bk, ok := rec.attrs["backend_kind"].(string); ok {
			if cnt, ok := rec.attrs["skipped_count"].(int64); ok {
				gotCounts[bk] += cnt
			}
		}
	}
	if gotCounts["s3"] != 2 || gotCounts["gcs"] != 1 || gotCounts["azurerm"] != 1 {
		t.Fatalf("debug skipped counts = %v, want map[s3:2 gcs:1 azurerm:1]", gotCounts)
	}
}

func TestOpenTofuEncryptedStateDegradesToPartialWithZeroResourcesAndNoCiphertextLeak(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"encrypted_data_and_version": `{"serial":4,"lineage":"lin-enc-a","encryption_version":"v0","encrypted_data":"SUPER-SECRET-CIPHERTEXT-AAA"}`,
		"meta_key_provider_dotted":   `{"serial":5,"lineage":"lin-enc-b","meta":{"key_provider.pbkdf2.mykey":"SUPER-SECRET-SALT-BBB"}}`,
		"meta_key_provider_nested":   `{"serial":6,"lineage":"lin-enc-c","meta":{"key_provider":{"aws_kms":"SUPER-SECRET-KMS-CCC"}},"resources":[{"mode":"managed","type":"aws_s3_bucket","name":"never_emit","instances":[{"attributes":{"acl":"private"}}]}]}`,
		"encryption_version_only":    `{"serial":7,"lineage":"lin-enc-d","encryption_version":"v0"}`,
	}

	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			parseOpts := testParseOptions(t, StateKey{BackendKind: BackendS3, Locator: "s3://enc-bkt/" + name + ".tfstate"}, nil, nil)
			if _, err := Parse(context.Background(), strings.NewReader(body), parseOpts); !errors.Is(err, ErrStateEncrypted) {
				t.Fatalf("Parse(%s) err = %v, want ErrStateEncrypted", name, err)
			}

			locator := "s3://enc-bkt/" + name + ".tfstate"
			res, err := Collect(testClaim(), strings.NewReader(body), CollectOptions{
				ObservedAt:  testObservedAt(),
				SourceURI:   locator,
				BackendKind: BackendS3,
				Locator:     locator,
			})
			if err != nil {
				t.Fatalf("Collect(%s) error = %v", name, err)
			}
			assertHostAccepts(t, res)
			if res.State != sdk.ResultPartial {
				t.Fatalf("State = %q, want partial", res.State)
			}
			if len(res.Facts) != 1 || res.Facts[0].Kind != FactKindStateWarning {
				t.Fatalf("Facts = %+v, want exactly 1 warning fact and 0 resource/snapshot facts", res.Facts)
			}
			fact := res.Facts[0]
			if fact.Payload["warning_kind"] != WarningKindUnsupportedEncryptedState ||
				fact.Payload["severity"] != SeverityWarning ||
				fact.Payload["actionability"] != ActionabilityOperatorActionRequired {
				t.Fatalf("warning payload = %#v", fact.Payload)
			}
			wantSum := sha256.Sum256([]byte(locator))
			wantKey := FactKindStateWarning + ":warning:" + WarningKindUnsupportedEncryptedState + ":" + hex.EncodeToString(wantSum[:])[:16]
			if fact.StableKey != wantKey {
				t.Fatalf("StableKey = %q, want %q", fact.StableKey, wantKey)
			}
			raw, _ := json.Marshal(res)
			for _, forbidden := range []string{
				"SUPER-SECRET-CIPHERTEXT-AAA",
				"SUPER-SECRET-SALT-BBB",
				"SUPER-SECRET-KMS-CCC",
				"enc-bkt",
				"never_emit",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("result leaked %q: %s", forbidden, raw)
				}
			}
		})
	}
}

func TestLegacyTerraformStateV3DegradesToPartialAndDistinctStableKeys(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		body        string
		wantVersion int
	}{
		{
			name:        "explicit_v3",
			body:        `{"version":3,"terraform_version":"0.11.15","serial":12,"lineage":"lin-v3","modules":[{"path":["root"],"resources":{"aws_instance.web":{"type":"aws_instance"}}}]}`,
			wantVersion: 3,
		},
		{
			name:        "explicit_v2",
			body:        `{"version":2,"serial":3,"lineage":"lin-v2","modules":[]}`,
			wantVersion: 2,
		},
		{
			name:        "omitted_version_with_modules_array",
			body:        `{"serial":5,"lineage":"lin-v3-implicit","modules":[{"path":["root"],"outputs":{},"resources":{}}]}`,
			wantVersion: 3,
		},
	}

	seenKeys := map[string]bool{}
	for _, tc := range cases {
		locator := "s3://legacy-bkt/" + tc.name + ".tfstate"
		parseOpts := testParseOptions(t, StateKey{BackendKind: BackendS3, Locator: locator}, nil, nil)
		_, parseErr := Parse(context.Background(), strings.NewReader(tc.body), parseOpts)
		if !errors.Is(parseErr, ErrUnsupportedStateVersion) {
			t.Fatalf("Parse(%s) err = %v, want ErrUnsupportedStateVersion", tc.name, parseErr)
		}

		res, err := Collect(testClaim(), strings.NewReader(tc.body), CollectOptions{
			ObservedAt:  testObservedAt(),
			SourceURI:   locator,
			BackendKind: BackendS3,
			Locator:     locator,
		})
		if err != nil {
			t.Fatalf("Collect(%s) error = %v", tc.name, err)
		}
		assertHostAccepts(t, res)
		if res.State != sdk.ResultPartial {
			t.Fatalf("Collect(%s) State = %q, want partial", tc.name, res.State)
		}
		if len(res.Facts) != 1 || res.Facts[0].Kind != FactKindStateWarning {
			t.Fatalf("Collect(%s) Facts = %+v, want 1 warning fact", tc.name, res.Facts)
		}
		fact := res.Facts[0]
		if fact.Payload["warning_kind"] != WarningKindUnsupportedStateVersion ||
			fact.Payload["severity"] != SeverityWarning ||
			fact.Payload["actionability"] != ActionabilityUpgradeStateFormat {
			t.Fatalf("Collect(%s) warning payload = %#v", tc.name, fact.Payload)
		}
		if gotVer, ok := fact.Payload["state_version"].(int); !ok || gotVer != tc.wantVersion {
			t.Fatalf("Collect(%s) state_version = %#v, want %d", tc.name, fact.Payload["state_version"], tc.wantVersion)
		}
		if seenKeys[fact.StableKey] {
			t.Fatalf("candidate warning StableKey collided: %q", fact.StableKey)
		}
		seenKeys[fact.StableKey] = true
	}

	// Negative control: fixture omitting version AND modules stays accepted.
	noVerV4 := `{"format_version":"1.0","serial":1,"lineage":"lin-ok","resources":[]}`
	okRes, err := Collect(testClaim(), strings.NewReader(noVerV4), CollectOptions{
		ObservedAt: testObservedAt(),
		SourceURI:  "s3://ok-bkt/v4.tfstate",
	})
	if err != nil || okRes.State != sdk.ResultComplete {
		t.Fatalf("Collect(omitted version without modules) = (%q, %v), want complete", okRes.State, err)
	}
}

func TestMultiInstanceForEachCountOutputsAndWriteOnlyRedaction(t *testing.T) {
	t.Parallel()

	state := `{
		"version": 4,
		"terraform_version": "1.11.0",
		"serial": 33,
		"lineage": "lin-multi-wo",
		"outputs": {
			"vpc_id": {"sensitive": false, "value": "vpc-12345"},
			"admin_pass": {"sensitive": true, "value": "super-secret-output-pass"},
			"creds_bundle": {"sensitive": true, "value": {"user": "root", "pass": "bundle-secret"}}
		},
		"resources": [
			{
				"mode": "managed",
				"type": "aws_db_instance",
				"name": "shards",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [
					{
						"index_key": "shard-alpha@internal",
						"attributes": {
							"arn": "arn:aws:rds:us-east-1:123456789012:db:alpha",
							"id": "db-alpha",
							"engine": "postgres",
							"password_wo": "wo-secret-alpha"
						}
					},
					{
						"index_key": "shard-beta@internal",
						"attributes": {
							"arn": "arn:aws:rds:us-east-1:123456789012:db:beta",
							"id": "db-beta",
							"engine": "postgres",
							"password_wo": "wo-secret-beta"
						}
					}
				]
			},
			{
				"mode": "managed",
				"type": "aws_subnet",
				"name": "az",
				"provider": "provider[\"registry.terraform.io/hashicorp/aws\"]",
				"instances": [
					{"index_key": 0, "attributes": {"arn": "arn:aws:ec2:us-east-1:123456789012:subnet/s0", "id": "subnet-0", "cidr_block": "10.0.0.0/24"}},
					{"index_key": 1, "attributes": {"arn": "arn:aws:ec2:us-east-1:123456789012:subnet/s1", "id": "subnet-1", "cidr_block": "10.0.1.0/24"}}
				]
			}
		]
	}`

	res, err := Collect(testClaim(), strings.NewReader(state), CollectOptions{
		ObservedAt:  testObservedAt(),
		SourceURI:   "gs://tf-bkt/multi.tfstate",
		BackendKind: BackendGCS,
		Locator:     "gs://tf-bkt/multi.tfstate",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if res.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete (statuses=%+v)", res.State, res.Statuses)
	}
	assertHostAccepts(t, res)

	raw, _ := json.Marshal(res.Facts)
	for _, secret := range []string{
		"super-secret-output-pass",
		"bundle-secret",
		"wo-secret-alpha",
		"wo-secret-beta",
		"shard-alpha@internal",
		"shard-beta@internal",
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("emitted facts leaked %q: %s", secret, raw)
		}
	}

	dbCount, subnetCount, outputCount := 0, 0, 0
	for _, fact := range res.Facts {
		switch fact.Kind {
		case FactKindStateResource:
			switch fact.Payload["type"] {
			case "aws_db_instance":
				dbCount++
			case "aws_subnet":
				subnetCount++
			}
		case FactKindStateOutput:
			outputCount++
		}
	}
	if dbCount != 2 || subnetCount != 2 || outputCount != 3 {
		t.Fatalf("counts = (db=%d, subnet=%d, output=%d), want (2, 2, 3)", dbCount, subnetCount, outputCount)
	}
}

func TestCollectLiveEncryptedAndLegacyV3ReturnPartialWarnings(t *testing.T) {
	t.Parallel()

	encBody := `{"serial":4,"lineage":"lin-enc","encrypted_data":"CIPHER-SECRET-XYZ","encryption_version":"v0"}`
	v3Body := `{"version":3,"serial":2,"lineage":"lin-v3","modules":[{"path":["root"]}]}`

	for _, tc := range []struct {
		name      string
		backend   BackendKind
		locator   string
		body      string
		wantKind  string
		wantAct   string
		scopeKind string
	}{
		{"gcs_encrypted", BackendGCS, "gs://gcp-b/stack.tfstate", encBody, WarningKindUnsupportedEncryptedState, ActionabilityOperatorActionRequired, "gcs"},
		{"azurerm_v3", BackendAzureRM, "azurerm://acct123/tfstate/stack.tfstate", v3Body, WarningKindUnsupportedStateVersion, ActionabilityUpgradeStateFormat, "azurerm"},
		{"remote_encrypted", BackendRemote, "tfe://app.terraform.io/org/ws", encBody, WarningKindUnsupportedEncryptedState, ActionabilityOperatorActionRequired, "remote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reader := stubStateReader{
				backend: tc.backend,
				body:    []byte(tc.body),
				cands:   []DiscoveryCandidate{{State: StateKey{BackendKind: tc.backend, Locator: tc.locator}}},
			}
			var seed DiscoverySeed
			switch tc.backend {
			case BackendGCS:
				seed = DiscoverySeed{Kind: BackendGCS, TargetScopeID: "s", Bucket: "gcp-b", Key: "stack.tfstate"}
			case BackendAzureRM:
				seed = DiscoverySeed{Kind: BackendAzureRM, TargetScopeID: "s", StorageAccountName: "acct123", ContainerName: "tfstate", Key: "stack.tfstate"}
			case BackendRemote:
				seed = DiscoverySeed{Kind: BackendRemote, TargetScopeID: "s", Organization: "org", Workspace: "ws"}
			}
			live := LiveConfig{
				Seeds:        []DiscoverySeed{seed},
				TargetScopes: []TargetScope{{TargetScopeID: "s", AllowedBackends: []string{tc.scopeKind}}},
			}
			res, err := CollectLiveState(context.Background(), liveTestClaim(), live, reader, CollectOptions{ObservedAt: testObservedAt()})
			if err != nil {
				t.Fatalf("CollectLiveState(%s) error = %v", tc.name, err)
			}
			assertHostAccepts(t, res)
			if res.State != sdk.ResultPartial || len(res.Facts) != 1 {
				t.Fatalf("CollectLiveState(%s) = (%q, %d facts), want partial with 1 warning", tc.name, res.State, len(res.Facts))
			}
			if res.Facts[0].Payload["warning_kind"] != tc.wantKind || res.Facts[0].Payload["actionability"] != tc.wantAct {
				t.Fatalf("warning payload = %#v", res.Facts[0].Payload)
			}
		})
	}
}
