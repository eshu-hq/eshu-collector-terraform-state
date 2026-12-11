// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

const stubWebIdentityXML = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
	`<AssumeRoleWithWebIdentityResult><Credentials>` +
	`<AccessKeyId>ASIAAMBIENT0001</AccessKeyId>` +
	`<SecretAccessKey>ambient-secret</SecretAccessKey>` +
	`<SessionToken>ambient-token</SessionToken>` +
	`<Expiration>2030-01-01T00:00:00Z</Expiration>` +
	`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`

func stubAssumeRoleXML(accessKey, secretKey, sessionToken string) string {
	return `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
		`<AssumeRoleResult><Credentials>` +
		`<AccessKeyId>` + accessKey + `</AccessKeyId>` +
		`<SecretAccessKey>` + secretKey + `</SecretAccessKey>` +
		`<SessionToken>` + sessionToken + `</SessionToken>` +
		`<Expiration>2030-01-01T00:00:00Z</Expiration>` +
		`</Credentials></AssumeRoleResult></AssumeRoleResponse>`
}

func TestParseLiveConfigCentralAssumeRoleValidation(t *testing.T) {
	t.Parallel()

	valid := map[string]any{
		"discovery": map[string]any{
			"backend_filters": []any{
				map[string]any{
					"target_scope_id": "prod-aws",
					"backend_kind":    "s3",
					"bucket":          "example-prod-tfstate",
					"region":          "us-east-1",
				},
			},
		},
		"target_scopes": []any{
			map[string]any{
				"target_scope_id":  "prod-aws",
				"provider":         "aws",
				"deployment_mode":  "central",
				"credential_mode":  "central_assume_role",
				"role_arn":         "arn:aws:iam::111122223333:role/eshu-tfstate-reader",
				"external_id":      "eshu-collector-ext",
				"allowed_regions":  []any{"us-east-1"},
				"allowed_backends": []any{"s3"},
			},
		},
	}
	live, err := ParseLiveConfig(valid)
	if err != nil {
		t.Fatalf("ParseLiveConfig(valid central_assume_role) error = %v", err)
	}
	if len(live.TargetScopes) != 1 {
		t.Fatalf("TargetScopes = %+v, want 1", live.TargetScopes)
	}
	got := live.TargetScopes[0]
	if got.CredentialMode != CredentialModeCentralAssumeRole ||
		got.RoleARN != "arn:aws:iam::111122223333:role/eshu-tfstate-reader" ||
		got.ExternalID != "eshu-collector-ext" {
		t.Fatalf("parsed TargetScope = %+v", got)
	}

	invalidCases := map[string]map[string]any{
		"central missing credential_mode": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"deployment_mode": "central",
			}},
		},
		"central_assume_role missing role_arn": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"deployment_mode": "central",
				"credential_mode": "central_assume_role",
			}},
		},
		"central_assume_role malformed role_arn": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"deployment_mode": "central",
				"credential_mode": "central_assume_role",
				"role_arn":        "not-an-arn",
			}},
		},
		"central_assume_role with account_local": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"deployment_mode": "account_local",
				"credential_mode": "central_assume_role",
				"role_arn":        "arn:aws:iam::111122223333:role/eshu-tfstate-reader",
			}},
		},
		"local_workload_identity with role_arn": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "local-aws",
				"deployment_mode": "account_local",
				"credential_mode": "local_workload_identity",
				"role_arn":        "arn:aws:iam::111122223333:role/eshu-tfstate-reader",
			}},
		},
		"blank credential_mode with external_id": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "local-aws",
				"external_id":     "unexpected",
			}},
		},
		"whitespace role_arn": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"deployment_mode": "central",
				"credential_mode": "central_assume_role",
				"role_arn":        " arn:aws:iam::111122223333:role/eshu-tfstate-reader ",
			}},
		},
		"whitespace external_id": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"deployment_mode": "central",
				"credential_mode": "central_assume_role",
				"role_arn":        "arn:aws:iam::111122223333:role/eshu-tfstate-reader",
				"external_id":     " ext ",
			}},
		},
		"unknown credential_mode": {
			"target_scopes": []any{map[string]any{
				"target_scope_id": "prod-aws",
				"credential_mode": "static_keys",
			}},
		},
	}
	for name, cfg := range invalidCases {
		if _, err := ParseLiveConfig(cfg); err == nil {
			t.Errorf("ParseLiveConfig(%s) error = nil, want failure", name)
		}
	}
}

func TestCollectLiveCentralAssumeRoleChainedIRSAAndS3(t *testing.T) {
	t.Parallel()

	var webIdentityCalls atomic.Int32
	var assumeRoleCalls atomic.Int32
	var mu sync.Mutex
	var sawExternalID string
	var sawRoleARN string
	var sawSTSAuth string
	var sawSTSSession string
	var s3AuthHeaders []string
	var s3SessionTokens []string

	stsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		switch r.Form.Get("Action") {
		case "AssumeRoleWithWebIdentity":
			webIdentityCalls.Add(1)
			_, _ = w.Write([]byte(stubWebIdentityXML))
		case "AssumeRole":
			assumeRoleCalls.Add(1)
			mu.Lock()
			sawRoleARN = r.Form.Get("RoleArn")
			sawExternalID = r.Form.Get("ExternalId")
			sawSTSAuth = r.Header.Get("Authorization")
			sawSTSSession = r.Header.Get("X-Amz-Security-Token")
			mu.Unlock()
			_, _ = w.Write([]byte(stubAssumeRoleXML("ASIAASSUMED9999", "assumed-secret", "assumed-token")))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer stsServer.Close()

	stateDoc := `{"format_version":"1.0","terraform_version":"1.9.8","serial":42,"lineage":"lin-cross-account","resources":[{"mode":"managed","type":"aws_s3_bucket","name":"app","instances":[{"attributes":{"arn":"arn:aws:s3:::example-app","acl":"private"}}]}]}`
	s3Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		s3AuthHeaders = append(s3AuthHeaders, r.Header.Get("Authorization"))
		s3SessionTokens = append(s3SessionTokens, r.Header.Get("X-Amz-Security-Token"))
		mu.Unlock()
		if r.URL.Query().Get("list-type") == "2" {
			w.Header().Set("Content-Type", "application/xml")
			// Emit > maxLiveCandidates (140 keys) to prove state_snapshot scope
			// filtering works cleanly on large cross-account state buckets.
			var b strings.Builder
			b.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
			for i := 0; i < 140; i++ {
				fmt.Fprintf(&b, `<Contents><Key>env-%03d/terraform.tfstate</Key></Contents>`, i)
			}
			b.WriteString(`</ListBucketResult>`)
			_, _ = w.Write([]byte(b.String()))
			return
		}
		if r.URL.Path == "/example-prod-tfstate/env-135/terraform.tfstate" {
			w.Header().Set("ETag", `"etag-135"`)
			_, _ = w.Write([]byte(stateDoc))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3Server.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("irsa-jwt-token\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	env := map[string]string{
		"AWS_ROLE_ARN":                "arn:aws:iam::999988887777:role/ops-collector",
		"AWS_WEB_IDENTITY_TOKEN_FILE": tokenFile,
		"AWS_STS_ENDPOINT":            stsServer.URL,
		"AWS_S3_ENDPOINT":             s3Server.URL,
	}
	reader, err := NewHTTPS3Reader(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("NewHTTPS3Reader: %v", err)
	}

	roleARN := "arn:aws:iam::111122223333:role/cross-account-reader"
	externalID := "ext-id-cross-account"
	live := LiveConfig{
		BackendFilters: []DiscoveryBackendFilter{
			{TargetScopeID: "prod-aws", BackendKind: BackendS3, Bucket: "example-prod-tfstate", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{
			{
				TargetScopeID:   "prod-aws",
				Provider:        "aws",
				DeploymentMode:  "central",
				CredentialMode:  CredentialModeCentralAssumeRole,
				RoleARN:         roleARN,
				ExternalID:      externalID,
				AllowedRegions:  []string{"us-east-1"},
				AllowedBackends: []string{"s3"},
			},
		},
	}
	targetLocator := "s3://example-prod-tfstate/env-135/terraform.tfstate"
	targetHash := ScopeLocatorHash(BackendS3, targetLocator)
	claim := liveTestClaim()
	claim.Scope = sdk.Scope{ID: "state_snapshot:s3:" + targetHash, Kind: "state_snapshot"}

	result, err := CollectLive(context.Background(), claim, live, reader, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive error = %v", err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("result.State = %q, want complete", result.State)
	}
	if want := "lineage=lin-cross-account serial=42"; result.Generation.FreshnessHint != want {
		t.Fatalf("FreshnessHint = %q, want %q", result.Generation.FreshnessHint, want)
	}
	assertHostAccepts(t, result)

	if webIdentityCalls.Load() != 1 || assumeRoleCalls.Load() != 1 {
		t.Fatalf("STS calls = (webIdentity=%d, assumeRole=%d), want (1, 1) with caching across ListKeys+GetObject", webIdentityCalls.Load(), assumeRoleCalls.Load())
	}
	if sawRoleARN != roleARN || sawExternalID != externalID {
		t.Fatalf("STS AssumeRole params = (%q, %q), want (%q, %q)", sawRoleARN, sawExternalID, roleARN, externalID)
	}
	if !strings.Contains(sawSTSAuth, "Credential=ASIAAMBIENT0001/") || sawSTSSession != "ambient-token" {
		t.Fatalf("STS AssumeRole signing = (auth=%q, token=%q), want ambient IRSA credentials", sawSTSAuth, sawSTSSession)
	}
	if len(s3AuthHeaders) != 2 {
		t.Fatalf("S3 request count = %d, want 2 (ListKeys + GetObject)", len(s3AuthHeaders))
	}
	for i := range s3AuthHeaders {
		if !strings.Contains(s3AuthHeaders[i], "Credential=ASIAASSUMED9999/") || s3SessionTokens[i] != "assumed-token" {
			t.Fatalf("S3 request %d signed with (%q, %q), want assumed role credentials", i, s3AuthHeaders[i], s3SessionTokens[i])
		}
	}
}

func TestAssumeRoleErrorClassificationAndRedaction(t *testing.T) {
	t.Parallel()

	roleARN := "arn:aws:iam::111122223333:role/secret-role-name"
	externalID := "secret-external-id"

	makeProvider := func(status int, body string) *credentialProvider {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(server.Close)
		env := map[string]string{
			"AWS_ACCESS_KEY_ID":     "AKIAAMBIENT",
			"AWS_SECRET_ACCESS_KEY": "ambient-secret",
			"AWS_STS_ENDPOINT":      server.URL,
		}
		return &credentialProvider{getenv: func(k string) string { return env[k] }}
	}

	// AccessDenied fails closed and never echoes roleARN or externalID.
	denied := makeProvider(http.StatusForbidden, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized for `+roleARN+` `+externalID+`</Message></Error></ErrorResponse>`)
	_, err := denied.forScope(context.Background(), "us-east-1", roleARN, externalID)
	if err == nil {
		t.Fatal("forScope(403) error = nil, want AccessDenied failure")
	}
	if errors.Is(err, ErrStateTransient) {
		t.Fatalf("forScope(403) wrapped ErrStateTransient: %v", err)
	}
	if strings.Contains(err.Error(), roleARN) || strings.Contains(err.Error(), externalID) {
		t.Fatalf("forScope(403) error leaked roleARN or externalID: %v", err)
	}
	if !strings.Contains(err.Error(), "AccessDenied") {
		t.Fatalf("forScope(403) error = %q, want AccessDenied code", err.Error())
	}

	// Throttling / 503 wraps ErrStateTransient so CollectLive retries cleanly.
	throttled := makeProvider(http.StatusServiceUnavailable, `<ErrorResponse><Error><Code>ServiceUnavailable</Code></Error></ErrorResponse>`)
	_, err = throttled.forScope(context.Background(), "us-east-1", roleARN, externalID)
	if !errors.Is(err, ErrStateTransient) {
		t.Fatalf("forScope(503) error = %v, want ErrStateTransient", err)
	}

	// ExpiredToken / InvalidClientTokenId wrap ErrStateTransient and clear
	// cached ambient credentials so the next retry refreshes IRSA creds.
	expired := makeProvider(http.StatusBadRequest, `<ErrorResponse><Error><Code>ExpiredToken</Code></Error></ErrorResponse>`)
	expired.cached = awsCredentials{AccessKey: "STALE", SecretKey: "stale", ExpiresAt: time.Now().Add(time.Hour)}
	_, err = expired.forScope(context.Background(), "us-east-1", roleARN, externalID)
	if !errors.Is(err, ErrStateTransient) {
		t.Fatalf("forScope(ExpiredToken) error = %v, want ErrStateTransient", err)
	}
	if expired.cached.AccessKey != "" {
		t.Fatalf("expired.cached = %+v, want invalidated ambient cache after ExpiredToken", expired.cached)
	}

	// Unparseable or missing STS Expiration must fail closed (never cache forever).
	badExp := makeProvider(http.StatusOK, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>sec</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>not-a-timestamp</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	if _, err := badExp.forScope(context.Background(), "us-east-1", roleARN, externalID); err == nil || !strings.Contains(err.Error(), "unparsable expiration") {
		t.Fatalf("forScope(bad Expiration) error = %v, want unparsable expiration error", err)
	}
	missingExp := makeProvider(http.StatusOK, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>sec</SecretAccessKey><SessionToken>tok</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>`)
	if _, err := missingExp.forScope(context.Background(), "us-east-1", roleARN, externalID); err == nil || !strings.Contains(err.Error(), "without expiration") {
		t.Fatalf("forScope(missing Expiration) error = %v, want missing expiration error", err)
	}
}

func TestReaderForTargetScopeFailsClosedOnUnknownScopeAndSnapshotNoMatchWarnsPartial(t *testing.T) {
	t.Parallel()

	reader := &HTTPS3Reader{}
	if _, err := readerForTargetScope(reader, []TargetScope{{TargetScopeID: "known"}}, "unknown"); err == nil {
		t.Fatal("readerForTargetScope(unknown) error = nil, want fail-closed error")
	}

	live := LiveConfig{
		BackendFilters: []DiscoveryBackendFilter{
			{TargetScopeID: "s", BackendKind: BackendS3, Bucket: "b", Region: "us-east-1"},
		},
		TargetScopes: []TargetScope{{TargetScopeID: "s", AllowedRegions: []string{"us-east-1"}, AllowedBackends: []string{"s3"}}},
	}
	claim := liveTestClaim()
	claim.Scope = sdk.Scope{ID: "state_snapshot:s3:deadbeef", Kind: "state_snapshot"}
	fake := &fakeLiveReader{lists: map[string][]string{"b/": {"other/terraform.tfstate"}}}
	result, err := CollectLive(context.Background(), claim, live, fake, CollectOptions{ObservedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("CollectLive(state_snapshot no match) error = %v, want nil partial warning", err)
	}
	if result.State != sdk.ResultPartial || len(result.Facts) != 1 || result.Facts[0].Payload["warning_kind"] != WarningKindStateMissing {
		t.Fatalf("CollectLive(state_snapshot no match) = (%q, %+v), want partial state_missing warning", result.State, result.Facts)
	}
}

func TestHTTPS3ReaderForScopeIsolatesRolesConcurrently(t *testing.T) {
	t.Parallel()

	stsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "text/xml")
		if strings.Contains(r.Form.Get("RoleArn"), "role-a") {
			_, _ = w.Write([]byte(stubAssumeRoleXML("ASIAROLEA", "secret-a", "tok-a")))
			return
		}
		_, _ = w.Write([]byte(stubAssumeRoleXML("ASIAROLEB", "secret-b", "tok-b")))
	}))
	defer stsServer.Close()

	env := map[string]string{
		"AWS_ACCESS_KEY_ID":     "AKIAAMBIENT",
		"AWS_SECRET_ACCESS_KEY": "ambient-secret",
		"AWS_STS_ENDPOINT":      stsServer.URL,
	}
	reader, err := NewHTTPS3Reader(func(k string) string { return env[k] }, nil)
	if err != nil {
		t.Fatalf("NewHTTPS3Reader: %v", err)
	}
	// Local scope returns base reader directly.
	if got := reader.ForScope(TargetScope{TargetScopeID: "local"}); got != reader {
		t.Fatal("ForScope(local) should reuse base HTTPS3Reader")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			creds, err := reader.credentialsForScope(context.Background(), "us-east-1", "arn:aws:iam::111111111111:role/role-a", "ext-a")
			if err != nil || creds.AccessKey != "ASIAROLEA" {
				t.Errorf("role-a creds = (%+v, %v)", creds, err)
			}
		}()
		go func() {
			defer wg.Done()
			creds, err := reader.credentialsForScope(context.Background(), "us-east-1", "arn:aws:iam::222222222222:role/role-b", "ext-b")
			if err != nil || creds.AccessKey != "ASIAROLEB" {
				t.Errorf("role-b creds = (%+v, %v)", creds, err)
			}
		}()
	}
	wg.Wait()
}
