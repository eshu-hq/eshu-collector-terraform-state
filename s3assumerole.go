// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ScopeAwareSourceReader is optionally implemented by a SourceReader that can
// bind per-target-scope credentials (such as central STS AssumeRole) before
// issuing S3 reads.
type ScopeAwareSourceReader interface {
	ForScope(scope TargetScope) SourceReader
}

type assumeRoleKey struct {
	roleARN    string
	externalID string
	region     string
}

// ForScope returns a SourceReader bound to the target scope's auth envelope.
// Local workload identity scopes reuse the receiver directly; central_assume_role
// scopes share the receiver's ambient and assumed-role credential cache while
// signing S3 requests with the assumed cross-account role.
func (reader *HTTPS3Reader) ForScope(scope TargetScope) SourceReader {
	roleARN := strings.TrimSpace(scope.RoleARN)
	if roleARN == "" {
		return reader
	}
	return &scopedHTTPS3Reader{
		base:       reader,
		roleARN:    roleARN,
		externalID: strings.TrimSpace(scope.ExternalID),
	}
}

type scopedHTTPS3Reader struct {
	base       *HTTPS3Reader
	roleARN    string
	externalID string
}

// GetObject fetches an S3 state object using the scoped assume-role session.
func (scoped *scopedHTTPS3Reader) GetObject(ctx context.Context, bucket, key, region string) (StateObject, error) {
	return scoped.base.getObjectWithScope(ctx, bucket, key, region, scoped.roleARN, scoped.externalID, "")
}

// GetObjectIfNoneMatch is the assume-role-bound conditional read.
func (scoped *scopedHTTPS3Reader) GetObjectIfNoneMatch(ctx context.Context, bucket, key, region, etag string) (StateObject, error) {
	return scoped.base.getObjectWithScope(ctx, bucket, key, region, scoped.roleARN, scoped.externalID, etag)
}

// ListKeys lists S3 state object keys using the scoped assume-role session.
func (scoped *scopedHTTPS3Reader) ListKeys(ctx context.Context, bucket, region, prefix string) ([]string, error) {
	return scoped.base.listKeysWithScope(ctx, bucket, region, prefix, scoped.roleARN, scoped.externalID)
}

func (reader *HTTPS3Reader) credentialsForScope(ctx context.Context, region, roleARN, externalID string) (awsCredentials, error) {
	reader.mu.Lock()
	if reader.provider == nil {
		getenv := reader.getenv
		httpClient := reader.client()
		reader.provider = &credentialProvider{
			getenv: getenv,
			http:   func() *http.Client { return httpClient },
		}
	}
	provider := reader.provider
	reader.mu.Unlock()
	return provider.forScope(ctx, region, roleARN, externalID)
}

func (provider *credentialProvider) forScope(ctx context.Context, region, roleARN, externalID string) (awsCredentials, error) {
	roleARN = strings.TrimSpace(roleARN)
	if roleARN == "" {
		return provider.forRegion(region)
	}
	stsRegion := strings.TrimSpace(region)
	if stsRegion == "" {
		stsRegion = "us-east-1"
	}
	key := assumeRoleKey{
		roleARN:    roleARN,
		externalID: strings.TrimSpace(externalID),
		region:     stsRegion,
	}
	now := time.Now().UTC()
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if cached, ok := provider.assumed[key]; ok && cached.valid(now) {
		return cached, nil
	}
	if !provider.cached.valid(now) {
		base, err := provider.resolveLocked(stsRegion)
		if err != nil {
			return awsCredentials{}, err
		}
		provider.cached = base
	}
	assumed, err := provider.assumeRoleLocked(ctx, provider.cached, key.roleARN, key.externalID, stsRegion)
	if err != nil {
		if isSTSAmbientTokenError(err) {
			provider.cached = awsCredentials{}
		}
		return awsCredentials{}, err
	}
	if assumed.ExpiresAt.IsZero() {
		return awsCredentials{}, fmt.Errorf("STS AssumeRole returned credentials without expiration")
	}
	if provider.assumed == nil {
		provider.assumed = map[assumeRoleKey]awsCredentials{}
	}
	provider.assumed[key] = assumed
	return assumed, nil
}

// assumeRoleLocked exchanges short-lived ambient credentials for a target
// account's cross-account role via SigV4-signed STS AssumeRole. It must run
// while provider.mu is held. Errors never echo roleARN, externalID, or secrets.
func (provider *credentialProvider) assumeRoleLocked(
	ctx context.Context,
	base awsCredentials,
	roleARN, externalID, stsRegion string,
) (awsCredentials, error) {
	endpoint, err := resolveSTSEndpoint(provider.getenv, stsRegion)
	if err != nil {
		return awsCredentials{}, err
	}
	form := url.Values{}
	form.Set("Action", "AssumeRole")
	form.Set("Version", "2011-06-15")
	form.Set("RoleArn", roleARN)
	form.Set("RoleSessionName", "eshu-collector-terraform-state")
	if externalID != "" {
		form.Set("ExternalId", externalID)
	}
	body := form.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return awsCredentials{}, fmt.Errorf("build STS AssumeRole request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	payloadHash := sha256Hex([]byte(body))
	signV4(request, base, stsRegion, "sts", payloadHash, time.Now().UTC())
	response, err := provider.httpClient().Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return awsCredentials{}, ctx.Err()
		}
		return awsCredentials{}, errors.Join(ErrStateTransient, fmt.Errorf("STS AssumeRole transport failure"))
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return awsCredentials{}, errors.Join(ErrStateTransient, fmt.Errorf("STS AssumeRole response read failure"))
	}
	if response.StatusCode != http.StatusOK {
		return awsCredentials{}, classifySTSAssumeRoleError(response.StatusCode, responseBody)
	}
	var envelope stsAssumeRoleAPIResponse
	if err := xml.Unmarshal(responseBody, &envelope); err != nil {
		return awsCredentials{}, fmt.Errorf("decode STS AssumeRole credentials: %w", err)
	}
	return parseSTSCredentials(envelope.Result.Credentials)
}

func classifySTSAssumeRoleError(statusCode int, raw []byte) error {
	var fault stsErrorResponse
	code := ""
	if err := xml.Unmarshal(raw, &fault); err == nil {
		code = strings.TrimSpace(fault.Error.Code)
	}
	msg := fmt.Sprintf("STS AssumeRole status %d", statusCode)
	if code != "" {
		msg = fmt.Sprintf("STS AssumeRole status %d: %s", statusCode, code)
	}
	switch statusCode {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return errors.Join(ErrStateTransient, errors.New(msg))
	default:
		if code == "Throttling" || code == "RequestLimitExceeded" || code == "ServiceUnavailable" ||
			code == "ExpiredToken" || code == "ExpiredTokenException" || code == "InvalidClientTokenId" {
			return errors.Join(ErrStateTransient, errors.New(msg))
		}
		return errors.New(msg)
	}
}

func isSTSAmbientTokenError(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, ": ExpiredToken") || strings.Contains(text, ": InvalidClientTokenId")
}

type stsAssumeRoleAPIResponse struct {
	XMLName xml.Name               `xml:"AssumeRoleResponse"`
	Result  stsAssumeRoleAPIResult `xml:"AssumeRoleResult"`
}

type stsAssumeRoleAPIResult struct {
	Credentials stsCredentials `xml:"Credentials"`
}

type stsErrorResponse struct {
	XMLName xml.Name    `xml:"ErrorResponse"`
	Error   stsErrorTag `xml:"Error"`
}

type stsErrorTag struct {
	Code string `xml:"Code"`
}
