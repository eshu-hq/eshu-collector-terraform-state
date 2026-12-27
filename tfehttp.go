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
	"strconv"
	"strings"

	"github.com/eshu-hq/eshu-sdk/collector/transport"
)

const (
	// TFEEndpointEnv names the optional operator override for the HCP Terraform
	// / TFE API base URL (allows loopback HTTP in tests, HTTPS otherwise).
	TFEEndpointEnv        = "ESHU_TFSTATE_TFE_ENDPOINT"
	tfeJSONAPIContentType = "application/vnd.api+json"
)

// HTTPTFEReader reads Terraform state snapshots and lists workspaces over the
// HCP Terraform / TFE JSON:API v2 using read-only Bearer tokens and a strict
// no-redirect HTTP client with single-hop credential-stripping download safety.
type HTTPTFEReader struct {
	Getenv        func(string) string
	HTTPClient    *http.Client
	customBaseURL *url.URL
}

// NewHTTPTFEReader constructs a TFE/HCP Terraform StateReader, validating
// optional ESHU_TFSTATE_TFE_ENDPOINT up front.
func NewHTTPTFEReader(getenv func(string) string, httpClient *http.Client) (*HTTPTFEReader, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	customBase, err := resolveTrustedBaseEndpoint("tfe", TFEEndpointEnv, getenv)
	if err != nil {
		return nil, err
	}
	return &HTTPTFEReader{
		Getenv:        getenv,
		HTTPClient:    noRedirectClient(httpClient),
		customBaseURL: customBase,
	}, nil
}

func (reader *HTTPTFEReader) client() *http.Client {
	return noRedirectClient(reader.HTTPClient)
}

func (reader *HTTPTFEReader) apiBaseURL(hostname string) (*url.URL, error) {
	if reader.customBaseURL != nil {
		return reader.customBaseURL, nil
	}
	host := strings.ToLower(strings.TrimSpace(hostname))
	if host == "" {
		host = DefaultTFEHostname
	}
	if err := validateTFEHostname(host); err != nil {
		return nil, err
	}
	return transport.ParseBaseURL("tfe", "https://"+host)
}

type tfeWorkspaceListResponse struct {
	Data []tfeWorkspaceData `json:"data"`
	Meta struct {
		Pagination struct {
			NextPage *int `json:"next-page"`
		} `json:"pagination"`
	} `json:"meta"`
}

type tfeWorkspaceSingleResponse struct {
	Data tfeWorkspaceData `json:"data"`
}

type tfeWorkspaceData struct {
	ID         string `json:"id"`
	Attributes struct {
		Name string `json:"name"`
	} `json:"attributes"`
}

type tfeStateVersionResponse struct {
	Data struct {
		ID         string `json:"id"`
		Attributes struct {
			HostedStateDownloadURL string `json:"hosted-state-download-url"`
		} `json:"attributes"`
	} `json:"data"`
}

// ListCandidates paginates TFE organization workspaces (JSON:API v2), optionally
// filtering workspace names by filter.Prefix.
func (reader *HTTPTFEReader) ListCandidates(ctx context.Context, filter DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	hostname := strings.ToLower(strings.TrimSpace(filter.Hostname))
	if hostname == "" {
		hostname = DefaultTFEHostname
	}
	org := strings.TrimSpace(filter.Organization)
	prefix := strings.TrimSpace(filter.Prefix)
	if org == "" || strings.Contains(org, "/") {
		return nil, fmt.Errorf("tfe list organization must not be blank")
	}
	base, err := reader.apiBaseURL(hostname)
	if err != nil {
		return nil, err
	}
	token, err := resolveTFEToken(hostname, reader.Getenv)
	if err != nil {
		return nil, err
	}
	candidates := []DiscoveryCandidate{}
	pageNum := 1
	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, fmt.Errorf("tfe workspace listing exceeds the page bound")
		}
		endpoint := strings.TrimRight(base.String(), "/") + "/api/v2/organizations/" + url.PathEscape(org) + "/workspaces?page%5Bnumber%5D=" + strconv.Itoa(pageNum) + "&page%5Bsize%5D=100"
		var respDoc tfeWorkspaceListResponse
		if err := reader.doJSONAPI(ctx, endpoint, token, &respDoc, hostname, org, ""); err != nil {
			return nil, err
		}
		for _, ws := range respDoc.Data {
			name := strings.TrimSpace(ws.Attributes.Name)
			if name == "" || strings.Contains(name, "/") {
				continue
			}
			if prefix != "" && !strings.HasPrefix(name, prefix) {
				continue
			}
			candidates = append(candidates, DiscoveryCandidate{
				State: StateKey{
					BackendKind: BackendRemote,
					Locator:     "tfe://" + hostname + "/" + org + "/" + name,
				},
				TargetScopeID: filter.TargetScopeID,
				Hostname:      hostname,
			})
		}
		if respDoc.Meta.Pagination.NextPage == nil || *respDoc.Meta.Pagination.NextPage <= pageNum {
			return candidates, nil
		}
		pageNum = *respDoc.Meta.Pagination.NextPage
	}
}

// ReadState resolves a TFE workspace's current (or version-pinned) state
// version and downloads the state document under strict URL trust, conditional
// Bearer auth, single credential-stripped redirect, and 32 MiB ceiling.
func (reader *HTTPTFEReader) ReadState(ctx context.Context, candidate DiscoveryCandidate) (StateObject, error) {
	if err := candidate.Validate(); err != nil {
		return StateObject{}, err
	}
	if normalizeBackendKind(string(candidate.State.BackendKind)) != BackendRemote {
		return StateObject{}, fmt.Errorf("tfe reader cannot read backend %q", candidate.State.BackendKind)
	}
	hostname, org, workspace := splitRemoteLocator(candidate.State.Locator)
	base, err := reader.apiBaseURL(hostname)
	if err != nil {
		return StateObject{}, err
	}
	token, err := resolveTFEToken(hostname, reader.Getenv)
	if err != nil {
		return StateObject{}, err
	}

	wsURL := strings.TrimRight(base.String(), "/") + "/api/v2/organizations/" + url.PathEscape(org) + "/workspaces/" + url.PathEscape(workspace)
	var wsDoc tfeWorkspaceSingleResponse
	if err := reader.doJSONAPI(ctx, wsURL, token, &wsDoc, hostname, org, workspace); err != nil {
		return StateObject{}, err
	}
	wsID := strings.TrimSpace(wsDoc.Data.ID)
	if wsID == "" {
		return StateObject{}, errors.Join(ErrStateMissing, fmt.Errorf("tfe workspace id missing"))
	}

	svURL := strings.TrimRight(base.String(), "/") + "/api/v2/workspaces/" + url.PathEscape(wsID) + "/current-state-version"
	if versionID := strings.TrimSpace(candidate.State.VersionID); versionID != "" {
		svURL = strings.TrimRight(base.String(), "/") + "/api/v2/state-versions/" + url.PathEscape(versionID)
	}
	var svDoc tfeStateVersionResponse
	if err := reader.doJSONAPI(ctx, svURL, token, &svDoc, hostname, org, workspace); err != nil {
		return StateObject{}, err
	}
	downloadRaw := strings.TrimSpace(svDoc.Data.Attributes.HostedStateDownloadURL)
	if downloadRaw == "" {
		return StateObject{}, errors.Join(ErrStateMissing, fmt.Errorf("tfe state version has no hosted-state-download-url"))
	}
	stateVersionID := strings.TrimSpace(svDoc.Data.ID)
	// The state version ID is the ETag fallback when the download carries no
	// ETag header, so a match here proves "unchanged" without a download.
	if candidate.IfNoneMatch != "" && stateVersionID != "" && stateVersionID == candidate.IfNoneMatch {
		return StateObject{ETag: stateVersionID, NotModified: true}, nil
	}
	return reader.downloadState(ctx, base, downloadRaw, stateVersionID, candidate.IfNoneMatch, token, hostname, org, workspace)
}

func (reader *HTTPTFEReader) doJSONAPI(ctx context.Context, rawURL, token string, out any, hostname, org, workspace string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return redactSensitiveStrings(fmt.Errorf("build tfe request: %w", err), hostname, org, workspace, token)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", tfeJSONAPIContentType)
	resp, err := reader.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return redactSensitiveStrings(fmt.Errorf("tfe request failed: %w", err), hostname, org, workspace, token)
	}
	raw, exceeded, readErr := readBoundedBody(resp.Body, maxListResponseBytes)
	_ = resp.Body.Close()
	if readErr != nil {
		return redactSensitiveStrings(fmt.Errorf("tfe read body: %w", readErr), hostname, org, workspace, token)
	}
	if resp.StatusCode != http.StatusOK {
		return classifyTFEStatusError(resp.StatusCode, hostname, org, workspace, token)
	}
	if exceeded {
		return fmt.Errorf("tfe JSON:API response exceeds 1 MiB cap")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return redactSensitiveStrings(fmt.Errorf("decode tfe JSON:API response: %w", err), hostname, org, workspace, token)
	}
	return nil
}

func (reader *HTTPTFEReader) downloadState(
	ctx context.Context,
	apiBase *url.URL,
	downloadRaw, stateVersionID, ifNoneMatch, token, hostname, org, workspace string,
) (StateObject, error) {
	conditional := ConditionalETagHeader(ifNoneMatch)
	targetURL, err := validateDownloadURL("tfe", downloadRaw)
	if err != nil {
		return StateObject{}, redactSensitiveStrings(err, hostname, org, workspace, token, downloadRaw)
	}
	sendAuth := sameURLHost(apiBase, targetURL)
	resp, err := reader.fetchDownloadOnce(ctx, targetURL, token, sendAuth, conditional, hostname, org, workspace)
	if err != nil {
		return StateObject{}, err
	}
	if isRedirectStatus(resp.StatusCode) {
		location := strings.TrimSpace(resp.Header.Get("Location"))
		_ = resp.Body.Close()
		if location == "" {
			return StateObject{}, fmt.Errorf("tfe download redirect missing Location header")
		}
		nextRaw := location
		if rel, parseErr := url.Parse(location); parseErr == nil && !rel.IsAbs() {
			nextRaw = targetURL.ResolveReference(rel).String()
		}
		nextURL, valErr := validateDownloadURL("tfe", nextRaw)
		if valErr != nil {
			return StateObject{}, redactSensitiveStrings(valErr, hostname, org, workspace, token, nextRaw)
		}
		// Always strip Authorization on the single permitted redirect hop.
		resp, err = reader.fetchDownloadOnce(ctx, nextURL, "", false, conditional, hostname, org, workspace)
		if err != nil {
			return StateObject{}, err
		}
		if isRedirectStatus(resp.StatusCode) {
			_ = resp.Body.Close()
			return StateObject{}, fmt.Errorf("tfe download exceeded maximum single redirect")
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if conditional != "" {
		if cond, handled, condErr := conditionalOutcome(resp.StatusCode, ifNoneMatch); handled {
			return cond, condErr
		}
	}
	if resp.StatusCode != http.StatusOK {
		return StateObject{}, classifyTFEStatusError(resp.StatusCode, hostname, org, workspace, token)
	}
	if resp.ContentLength > maxLiveStateBytes {
		return StateObject{}, fmt.Errorf("%w (tfe)", ErrStateTooLarge)
	}
	raw, exceeded, err := readBoundedBody(resp.Body, maxLiveStateBytes)
	if err != nil {
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("tfe download body: %w", err), hostname, org, workspace, token)
	}
	if exceeded {
		return StateObject{}, fmt.Errorf("%w (tfe)", ErrStateTooLarge)
	}
	etag := strings.Trim(resp.Header.Get("ETag"), `"`)
	if etag == "" {
		etag = stateVersionID
	}
	return StateObject{Body: raw, ETag: etag}, nil
}

func (reader *HTTPTFEReader) fetchDownloadOnce(
	ctx context.Context,
	targetURL *url.URL,
	token string,
	sendAuth bool,
	ifNoneMatch string,
	hostname, org, workspace string,
) (*http.Response, error) {
	rawTarget := targetURL.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawTarget, nil)
	if err != nil {
		return nil, redactSensitiveStrings(
			fmt.Errorf("build tfe download request: %w", err),
			rawTarget, targetURL.RawQuery, hostname, org, workspace, token,
		)
	}
	if sendAuth && token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := reader.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, redactSensitiveStrings(
			fmt.Errorf("tfe download request failed: %w", err),
			rawTarget, targetURL.RawQuery, hostname, org, workspace, token,
		)
	}
	return resp, nil
}

func sameURLHost(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Host, b.Host)
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

func splitRemoteLocator(locator string) (hostname, org, workspace string) {
	rest, _ := strings.CutPrefix(locator, "tfe://")
	hostname, afterHost, _ := strings.Cut(rest, "/")
	org, workspace, _ = strings.Cut(afterHost, "/")
	return hostname, org, workspace
}

func classifyTFEStatusError(statusCode int, hostname, org, workspace, token string) error {
	switch statusCode {
	case http.StatusNotFound:
		return errors.Join(ErrStateMissing, fmt.Errorf("tfe state not found"))
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return errors.Join(ErrStateTransient, fmt.Errorf("tfe transient status %d", statusCode))
	case http.StatusUnauthorized, http.StatusForbidden:
		return redactSensitiveStrings(fmt.Errorf("tfe access denied (status %d)", statusCode), hostname, org, workspace, token)
	default:
		return redactSensitiveStrings(fmt.Errorf("tfe unexpected status %d", statusCode), hostname, org, workspace, token)
	}
}
