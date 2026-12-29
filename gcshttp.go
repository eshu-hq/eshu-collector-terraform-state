// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/eshu-hq/eshu-sdk/collector/transport"
	"golang.org/x/oauth2"
)

// GCSEndpointEnv names the optional operator override for the GCS JSON API
// base URL (default: https://storage.googleapis.com).
const GCSEndpointEnv = "ESHU_TFSTATE_GCS_ENDPOINT"

const defaultGCSEndpoint = "https://storage.googleapis.com"

// HTTPGCSReader reads Terraform state objects and lists bucket prefixes over
// the GCS JSON API v1 using read-only OAuth2/ADC credentials and no-redirect
// stdlib HTTP transport.
type HTTPGCSReader struct {
	TokenSource oauth2.TokenSource
	HTTPClient  *http.Client
	baseURL     *url.URL
	mu          sync.Mutex
}

// NewHTTPGCSReader constructs a GCS StateReader, validating ESHU_TFSTATE_GCS_ENDPOINT
// when set so untrusted endpoints fail closed before any request is issued.
func NewHTTPGCSReader(getenv func(string) string, httpClient *http.Client) (*HTTPGCSReader, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	baseURL, err := resolveTrustedBaseEndpoint("gcs", GCSEndpointEnv, getenv)
	if err != nil {
		return nil, err
	}
	if baseURL == nil {
		baseURL, err = transport.ParseBaseURL("gcs", defaultGCSEndpoint)
		if err != nil {
			return nil, err
		}
	}
	return &HTTPGCSReader{
		HTTPClient: noRedirectClient(httpClient),
		baseURL:    baseURL,
	}, nil
}

func (reader *HTTPGCSReader) client() *http.Client {
	return noRedirectClient(reader.HTTPClient)
}

func (reader *HTTPGCSReader) endpointBase() *url.URL {
	if reader.baseURL != nil {
		return reader.baseURL
	}
	u, _ := transport.ParseBaseURL("gcs", defaultGCSEndpoint)
	return u
}

type gcsListObjectsResponse struct {
	Items         []gcsObjectItem `json:"items"`
	NextPageToken string          `json:"nextPageToken"`
}

type gcsObjectItem struct {
	Name string `json:"name"`
}

// ListCandidates paginates GCS JSON API v1 objects under filter.Bucket and
// filter.Prefix, skipping directory placeholders, .tflock lockfiles, and
// .tfstate.backup files.
func (reader *HTTPGCSReader) ListCandidates(ctx context.Context, filter DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	bucket := strings.TrimSpace(filter.Bucket)
	prefix := strings.TrimLeft(strings.TrimSpace(filter.Prefix), "/")
	if bucket == "" {
		return nil, fmt.Errorf("gcs list bucket must not be blank")
	}
	token, err := reader.bearerToken(ctx)
	if err != nil {
		return nil, err
	}
	base := reader.endpointBase()
	candidates := []DiscoveryCandidate{}
	skippedLockOrBackup := 0
	defer func() {
		logSkippedStateObjects(ctx, BackendGCS, skippedLockOrBackup)
	}()
	pageToken := ""
	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, fmt.Errorf("gcs listing exceeds the page bound")
		}
		query := url.Values{}
		query.Set("fields", "items(name),nextPageToken")
		query.Set("maxResults", "1000")
		if prefix != "" {
			query.Set("prefix", prefix)
		}
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}
		reqURL := strings.TrimRight(base.String(), "/") + "/storage/v1/b/" + url.PathEscape(bucket) + "/o?" + query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, redactSensitiveStrings(fmt.Errorf("build gcs list request: %w", err), bucket, prefix, token)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := reader.client().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, redactSensitiveStrings(fmt.Errorf("gcs list request failed: %w", err), bucket, prefix, token)
		}
		raw, exceeded, readErr := readBoundedBody(resp.Body, maxListResponseBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, redactSensitiveStrings(fmt.Errorf("gcs list read body: %w", readErr), bucket, prefix, token)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, classifyGCSStatusError(resp.StatusCode, bucket, prefix, token)
		}
		if exceeded {
			return nil, fmt.Errorf("gcs listing response exceeds 1 MiB cap")
		}
		var listing gcsListObjectsResponse
		if err := json.Unmarshal(raw, &listing); err != nil {
			return nil, redactSensitiveStrings(fmt.Errorf("decode gcs listing: %w", err), bucket, prefix, token)
		}
		for _, item := range listing.Items {
			name := strings.TrimLeft(strings.TrimSpace(item.Name), "/")
			if skip, lockOrBackup := classifySkippedStateObjectKey(name); skip {
				if lockOrBackup {
					skippedLockOrBackup++
				}
				continue
			}
			candidates = append(candidates, DiscoveryCandidate{
				State: StateKey{
					BackendKind: BackendGCS,
					Locator:     "gs://" + bucket + "/" + name,
				},
				TargetScopeID: filter.TargetScopeID,
			})
		}
		pageToken = strings.TrimSpace(listing.NextPageToken)
		if pageToken == "" {
			return candidates, nil
		}
	}
}

// ReadState reads one exact GCS state object (alt=media, optional generation)
// with a 32 MiB body cap and credential/locator redaction on errors.
func (reader *HTTPGCSReader) ReadState(ctx context.Context, candidate DiscoveryCandidate) (StateObject, error) {
	if err := candidate.Validate(); err != nil {
		return StateObject{}, err
	}
	if normalizeBackendKind(string(candidate.State.BackendKind)) != BackendGCS {
		return StateObject{}, fmt.Errorf("gcs reader cannot read backend %q", candidate.State.BackendKind)
	}
	bucket, object := splitGCSLocator(candidate.State.Locator)
	token, err := reader.bearerToken(ctx)
	if err != nil {
		return StateObject{}, err
	}
	base := reader.endpointBase()
	query := url.Values{}
	query.Set("alt", "media")
	if gen := strings.TrimSpace(candidate.State.VersionID); gen != "" {
		query.Set("generation", gen)
	}
	reqURL := strings.TrimRight(base.String(), "/") + "/storage/v1/b/" + url.PathEscape(bucket) + "/o/" + url.PathEscape(object) + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("build gcs read request: %w", err), bucket, object, token)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	conditional := ConditionalETagHeader(candidate.IfNoneMatch)
	if conditional != "" {
		req.Header.Set("If-None-Match", conditional)
	}
	resp, err := reader.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return StateObject{}, ctx.Err()
		}
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("gcs read request failed: %w", err), bucket, object, token)
	}
	defer func() { _ = resp.Body.Close() }()
	if conditional != "" {
		if cond, handled, condErr := conditionalOutcome(resp.StatusCode, candidate.IfNoneMatch); handled {
			return cond, condErr
		}
	}
	if resp.StatusCode != http.StatusOK {
		return StateObject{}, classifyGCSStatusError(resp.StatusCode, bucket, object, token)
	}
	if resp.ContentLength > maxLiveStateBytes {
		return StateObject{}, fmt.Errorf("%w (gcs)", ErrStateTooLarge)
	}
	raw, exceeded, err := readBoundedBody(resp.Body, maxLiveStateBytes)
	if err != nil {
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("gcs read body: %w", err), bucket, object, token)
	}
	if exceeded {
		return StateObject{}, fmt.Errorf("%w (gcs)", ErrStateTooLarge)
	}
	return StateObject{
		Body: raw,
		ETag: strings.Trim(resp.Header.Get("ETag"), `"`),
	}, nil
}

func splitGCSLocator(locator string) (string, string) {
	rest, _ := strings.CutPrefix(locator, "gs://")
	bucket, object, _ := strings.Cut(rest, "/")
	return bucket, object
}

func classifyGCSStatusError(statusCode int, bucket, object, token string) error {
	switch statusCode {
	case http.StatusNotFound:
		return errors.Join(ErrStateMissing, fmt.Errorf("gcs object not found"))
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return errors.Join(ErrStateTransient, fmt.Errorf("gcs transient status %d", statusCode))
	case http.StatusUnauthorized, http.StatusForbidden:
		return redactSensitiveStrings(fmt.Errorf("gcs access denied (status %d)", statusCode), bucket, object, token)
	default:
		return redactSensitiveStrings(fmt.Errorf("gcs unexpected status %d", statusCode), bucket, object, token)
	}
}
