// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
)

const (
	// AzureBlobEndpointEnv names the optional operator override for the Azure
	// Blob Storage REST base URL (for Azurite/offline tests or sovereign mirrors).
	AzureBlobEndpointEnv = "ESHU_TFSTATE_AZURE_BLOB_ENDPOINT"
	// azureBlobAPIVersion pins the Azure Blob Storage REST API version header.
	azureBlobAPIVersion = "2023-11-03"
)

// HTTPAzureRMReader reads Terraform state blobs and lists container prefixes
// over the Azure Blob REST API using read-only Entra ID / Workload Identity
// bearer tokens and no-redirect stdlib HTTP transport.
type HTTPAzureRMReader struct {
	Credential    azcore.TokenCredential
	HTTPClient    *http.Client
	customBaseURL *url.URL
	storageSuffix string
	mu            sync.Mutex
}

// NewHTTPAzureRMReader constructs an AzureRM StateReader, validating
// AZURE_ENVIRONMENT and optional ESHU_TFSTATE_AZURE_BLOB_ENDPOINT up front.
func NewHTTPAzureRMReader(getenv func(string) string, httpClient *http.Client) (*HTTPAzureRMReader, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	suffix, err := resolveAzureStorageSuffix(getenv)
	if err != nil {
		return nil, err
	}
	customBase, err := resolveTrustedBaseEndpoint("azurerm", AzureBlobEndpointEnv, getenv)
	if err != nil {
		return nil, err
	}
	return &HTTPAzureRMReader{
		HTTPClient:    noRedirectClient(httpClient),
		customBaseURL: customBase,
		storageSuffix: suffix,
	}, nil
}

func resolveAzureStorageSuffix(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	env := strings.ToLower(strings.TrimSpace(getenv("AZURE_ENVIRONMENT")))
	switch env {
	case "", "public", "azurepubliccloud", "azurecloud":
		return "core.windows.net", nil
	case "usgovernment", "azureusgovernment", "azureusgovernmentcloud":
		return "core.usgovcloudapi.net", nil
	case "china", "azurechina", "azurechinacloud":
		return "core.chinacloudapi.cn", nil
	default:
		return "", fmt.Errorf("unsupported AZURE_ENVIRONMENT %q", env)
	}
}

func (reader *HTTPAzureRMReader) client() *http.Client {
	return noRedirectClient(reader.HTTPClient)
}

func (reader *HTTPAzureRMReader) accountBaseURL(storageAccount string) string {
	if reader.customBaseURL != nil {
		return strings.TrimRight(reader.customBaseURL.String(), "/") + "/" + url.PathEscape(storageAccount)
	}
	suffix := reader.storageSuffix
	if suffix == "" {
		suffix = "core.windows.net"
	}
	return "https://" + storageAccount + ".blob." + suffix
}

func escapeBlobPath(blob string) string {
	segments := strings.Split(strings.TrimLeft(blob, "/"), "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	return strings.Join(segments, "/")
}

type azureListBlobsResult struct {
	XMLName    xml.Name          `xml:"EnumerationResults"`
	Blobs      []azureBlobRecord `xml:"Blobs>Blob"`
	NextMarker string            `xml:"NextMarker"`
}

type azureBlobRecord struct {
	Name string `xml:"Name"`
}

// ListCandidates paginates Azure Blob container listings, skipping directory
// markers, .tflock lockfiles, and .tfstate.backup files.
func (reader *HTTPAzureRMReader) ListCandidates(ctx context.Context, filter DiscoveryBackendFilter) ([]DiscoveryCandidate, error) {
	account := strings.TrimSpace(filter.StorageAccountName)
	container := strings.TrimSpace(filter.ContainerName)
	prefix := strings.TrimLeft(strings.TrimSpace(filter.Prefix), "/")
	if !isValidAzureStorageAccount(account) || container == "" {
		return nil, fmt.Errorf("azurerm list requires valid storage_account_name and container_name")
	}
	token, err := reader.bearerToken(ctx)
	if err != nil {
		return nil, err
	}
	base := reader.accountBaseURL(account)
	candidates := []DiscoveryCandidate{}
	skippedLockOrBackup := 0
	defer func() {
		logSkippedStateObjects(ctx, BackendAzureRM, skippedLockOrBackup)
	}()
	marker := ""
	for page := 0; ; page++ {
		if page >= maxListPages {
			return nil, fmt.Errorf("azurerm listing exceeds the page bound")
		}
		query := url.Values{}
		query.Set("restype", "container")
		query.Set("comp", "list")
		query.Set("maxresults", "1000")
		if prefix != "" {
			query.Set("prefix", prefix)
		}
		if marker != "" {
			query.Set("marker", marker)
		}
		reqURL := base + "/" + url.PathEscape(container) + "?" + query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return nil, redactSensitiveStrings(fmt.Errorf("build azurerm list request: %w", err), account, container, prefix, token)
		}
		setAzureHeaders(req, token)
		resp, err := reader.client().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, redactSensitiveStrings(fmt.Errorf("azurerm list request failed: %w", err), account, container, prefix, token)
		}
		raw, exceeded, readErr := readBoundedBody(resp.Body, maxListResponseBytes)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, redactSensitiveStrings(fmt.Errorf("azurerm list read body: %w", readErr), account, container, prefix, token)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, classifyAzureStatusError(resp.StatusCode, account, container, prefix, token)
		}
		if exceeded {
			return nil, fmt.Errorf("azurerm listing response exceeds 1 MiB cap")
		}
		var listing azureListBlobsResult
		if err := xml.Unmarshal(raw, &listing); err != nil {
			return nil, redactSensitiveStrings(fmt.Errorf("decode azurerm listing: %w", err), account, container, prefix, token)
		}
		for _, blob := range listing.Blobs {
			name := strings.TrimLeft(strings.TrimSpace(blob.Name), "/")
			if skip, lockOrBackup := classifySkippedStateObjectKey(name); skip {
				if lockOrBackup {
					skippedLockOrBackup++
				}
				continue
			}
			candidates = append(candidates, DiscoveryCandidate{
				State: StateKey{
					BackendKind: BackendAzureRM,
					Locator:     "azurerm://" + account + "/" + container + "/" + name,
				},
				TargetScopeID: filter.TargetScopeID,
			})
		}
		marker = strings.TrimSpace(listing.NextMarker)
		if marker == "" {
			return candidates, nil
		}
	}
}

// ReadState reads one exact AzureRM state blob (with optional versionid) under
// the 32 MiB cap, redacting account, container, key, and bearer token on errors.
func (reader *HTTPAzureRMReader) ReadState(ctx context.Context, candidate DiscoveryCandidate) (StateObject, error) {
	if err := candidate.Validate(); err != nil {
		return StateObject{}, err
	}
	if normalizeBackendKind(string(candidate.State.BackendKind)) != BackendAzureRM {
		return StateObject{}, fmt.Errorf("azurerm reader cannot read backend %q", candidate.State.BackendKind)
	}
	account, container, key := splitAzureRMLocator(candidate.State.Locator)
	token, err := reader.bearerToken(ctx)
	if err != nil {
		return StateObject{}, err
	}
	reqURL := reader.accountBaseURL(account) + "/" + url.PathEscape(container) + "/" + escapeBlobPath(key)
	if versionID := strings.TrimSpace(candidate.State.VersionID); versionID != "" {
		query := url.Values{}
		query.Set("versionid", versionID)
		reqURL += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("build azurerm read request: %w", err), account, container, key, token)
	}
	setAzureHeaders(req, token)
	conditional := ConditionalETagHeader(candidate.IfNoneMatch)
	if conditional != "" {
		req.Header.Set("If-None-Match", conditional)
	}
	resp, err := reader.client().Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return StateObject{}, ctx.Err()
		}
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("azurerm read request failed: %w", err), account, container, key, token)
	}
	defer func() { _ = resp.Body.Close() }()
	if conditional != "" {
		if cond, handled, condErr := conditionalOutcome(resp.StatusCode, candidate.IfNoneMatch); handled {
			return cond, condErr
		}
	}
	if resp.StatusCode != http.StatusOK {
		return StateObject{}, classifyAzureStatusError(resp.StatusCode, account, container, key, token)
	}
	if resp.ContentLength > maxLiveStateBytes {
		return StateObject{}, fmt.Errorf("%w (azurerm)", ErrStateTooLarge)
	}
	raw, exceeded, err := readBoundedBody(resp.Body, maxLiveStateBytes)
	if err != nil {
		return StateObject{}, redactSensitiveStrings(fmt.Errorf("azurerm read body: %w", err), account, container, key, token)
	}
	if exceeded {
		return StateObject{}, fmt.Errorf("%w (azurerm)", ErrStateTooLarge)
	}
	return StateObject{
		Body: raw,
		ETag: strings.Trim(resp.Header.Get("ETag"), `"`),
	}, nil
}

func setAzureHeaders(req *http.Request, token string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-ms-version", azureBlobAPIVersion)
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
}

func splitAzureRMLocator(locator string) (account, container, key string) {
	rest, _ := strings.CutPrefix(locator, "azurerm://")
	account, afterAccount, _ := strings.Cut(rest, "/")
	container, key, _ = strings.Cut(afterAccount, "/")
	return account, container, key
}

func classifyAzureStatusError(statusCode int, account, container, key, token string) error {
	switch statusCode {
	case http.StatusNotFound:
		return errors.Join(ErrStateMissing, fmt.Errorf("azurerm blob not found"))
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return errors.Join(ErrStateTransient, fmt.Errorf("azurerm transient status %d", statusCode))
	case http.StatusUnauthorized, http.StatusForbidden:
		return redactSensitiveStrings(fmt.Errorf("azurerm access denied (status %d)", statusCode), account, container, key, token)
	default:
		return redactSensitiveStrings(fmt.Errorf("azurerm unexpected status %d", statusCode), account, container, key, token)
	}
}
