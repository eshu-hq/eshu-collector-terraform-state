// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"
)

// BackendKind identifies the Terraform state backend family.
type BackendKind string

const (
	// BackendLocal identifies an exact operator-approved local state file.
	BackendLocal BackendKind = "local"
	// BackendS3 identifies an exact S3 object state backend.
	BackendS3 BackendKind = "s3"
	// BackendGCS identifies a Google Cloud Storage state backend.
	BackendGCS BackendKind = "gcs"
	// BackendAzureRM identifies an Azure Blob Storage state backend.
	BackendAzureRM BackendKind = "azurerm"
	// BackendRemote identifies an HCP Terraform / Terraform Enterprise state backend.
	BackendRemote BackendKind = "remote"

	// DefaultTFEHostname is the default HCP Terraform API host when hostname is omitted.
	DefaultTFEHostname = "app.terraform.io"
)

// normalizeBackendKind lowercases a configured backend kind and maps the
// Terraform "cloud" block alias to canonical BackendRemote ("remote").
func normalizeBackendKind(raw string) BackendKind {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "cloud" {
		return BackendRemote
	}
	return BackendKind(trimmed)
}

// StateKey identifies one exact state snapshot source.
type StateKey struct {
	BackendKind BackendKind
	Locator     string
	VersionID   string
}

// Validate checks that the key names one exact readable, credential-free state
// source and never targets a .tflock lock file.
func (key StateKey) Validate() error {
	locator := strings.TrimSpace(key.Locator)
	if locator != key.Locator {
		return fmt.Errorf("terraform state source locator must not have surrounding whitespace")
	}
	versionID := strings.TrimSpace(key.VersionID)
	if versionID != key.VersionID {
		return fmt.Errorf("terraform state source version_id must not have surrounding whitespace")
	}
	if strings.HasSuffix(strings.ToLower(locator), ".tflock") {
		return fmt.Errorf("state locator must not target a .tflock lock file")
	}
	switch normalizeBackendKind(string(key.BackendKind)) {
	case BackendLocal:
		if !strings.HasPrefix(locator, "/") {
			return fmt.Errorf("local state locator must be absolute")
		}
		if versionID != "" {
			return fmt.Errorf("local state version_id is unsupported")
		}
	case BackendS3:
		return validateS3Locator(locator)
	case BackendGCS:
		return validateGCSLocator(locator)
	case BackendAzureRM:
		return validateAzureRMLocator(locator)
	case BackendRemote:
		return validateRemoteLocator(locator)
	default:
		return fmt.Errorf("unsupported terraform state backend kind %q", key.BackendKind)
	}
	return nil
}

// DiscoveryBackendFilter scopes backend discovery without naming individual
// repositories. Empty fields are wildcards; target_scope_id is routing
// metadata applied to matching candidates.
type DiscoveryBackendFilter struct {
	TargetScopeID      string
	BackendKind        BackendKind
	Bucket             string
	Key                string
	Prefix             string
	Region             string
	StorageAccountName string
	ContainerName      string
	Hostname           string
	Organization       string
	Workspace          string
}

// DiscoverySeed is one exact operator-approved state locator. PreviousETag
// stays unset: it is durable freshness metadata the host owns, never claim
// config.
type DiscoverySeed struct {
	Kind               BackendKind
	TargetScopeID      string
	Path               string
	Bucket             string
	Key                string
	Prefix             string
	Region             string
	StorageAccountName string
	ContainerName      string
	Hostname           string
	Organization       string
	Workspace          string
	VersionID          string
}

// DiscoveryCandidate is one exact Terraform state object to read.
type DiscoveryCandidate struct {
	State         StateKey
	TargetScopeID string
	Region        string
	Hostname      string
	// IfNoneMatch, when set, is the stored object ETag (quotes stripped) a
	// reader sends as If-None-Match. A matching object returns
	// StateObject.NotModified with no body; a rejected condition (412/410)
	// returns ErrStateConditionFailed. It is set by the cursor logic only,
	// never by discovery or claim config.
	IfNoneMatch string
}

// Validate checks that the candidate names an exact state source.
func (candidate DiscoveryCandidate) Validate() error {
	if err := candidate.State.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(candidate.TargetScopeID) != candidate.TargetScopeID {
		return fmt.Errorf("terraform state target_scope_id must not have surrounding whitespace")
	}
	return nil
}

// Credential modes supported for live AWS target scopes.
const (
	// CredentialModeLocalWorkloadIdentity signs S3 reads directly with the
	// pod or process ambient workload identity (IRSA or AWS_* env).
	CredentialModeLocalWorkloadIdentity = "local_workload_identity"
	// CredentialModeCentralAssumeRole exchanges ambient workload credentials
	// for short-lived cross-account credentials via STS AssumeRole.
	CredentialModeCentralAssumeRole = "central_assume_role"
)

// TargetScope is the host's per-scope routing and auth envelope: identity,
// deployment/credential mode (local workload identity or central STS
// AssumeRole with optional external_id), plus backend, region, and hostname
// allowlists.
type TargetScope struct {
	TargetScopeID    string
	Provider         string
	DeploymentMode   string
	CredentialMode   string
	RoleARN          string
	ExternalID       string
	AllowedRegions   []string
	AllowedBackends  []string
	AllowedHostnames []string
}

// LiveConfig is the parsed live-source claim configuration: discovery plus
// target scopes, with no file input and no credential material.
type LiveConfig struct {
	Seeds          []DiscoverySeed
	BackendFilters []DiscoveryBackendFilter
	TargetScopes   []TargetScope
}

// HasLiveDiscovery reports whether the raw config carries a live-source
// activation (discovery or target_scopes) as opposed to a file input.
func HasLiveDiscovery(config map[string]any) bool {
	if config == nil {
		return false
	}
	if discovery, ok := config["discovery"].(map[string]any); ok && len(discovery) > 0 {
		return true
	}
	if scopes, ok := config["target_scopes"].([]any); ok && len(scopes) > 0 {
		return true
	}
	return false
}

// ParseLiveConfig parses the host's discovery/target_scopes activation into
// typed config, failing closed on malformed values or embedded credential keys.
func ParseLiveConfig(config map[string]any) (LiveConfig, error) {
	if err := rejectConfigCredentialKeys(config); err != nil {
		return LiveConfig{}, err
	}
	var live LiveConfig
	discovery, _ := config["discovery"].(map[string]any)
	if config["discovery"] != nil && discovery == nil {
		return LiveConfig{}, fmt.Errorf("config discovery must be an object")
	}
	if discovery != nil {
		filters, err := parseBackendFilters(discovery["backend_filters"])
		if err != nil {
			return LiveConfig{}, err
		}
		live.BackendFilters = filters
		seeds, err := parseSeeds(discovery["seeds"])
		if err != nil {
			return LiveConfig{}, err
		}
		live.Seeds = seeds
	}
	scopes, err := parseTargetScopes(config["target_scopes"])
	if err != nil {
		return LiveConfig{}, err
	}
	live.TargetScopes = scopes
	return live, nil
}

func parseBackendFilters(raw any) ([]DiscoveryBackendFilter, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config discovery.backend_filters must be an array")
	}
	filters := make([]DiscoveryBackendFilter, 0, len(items))
	for index, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("config discovery.backend_filters[%d] must be an object", index)
		}
		filter, err := parseOneBackendFilter(entry)
		if err != nil {
			return nil, fmt.Errorf("config discovery.backend_filters[%d]: %w", index, err)
		}
		filters = append(filters, filter)
	}
	return normalizedBackendFilters(filters), nil
}

func parseOneBackendFilter(entry map[string]any) (DiscoveryBackendFilter, error) {
	var f DiscoveryBackendFilter
	var err error
	if f.TargetScopeID, err = optionalConfigString(entry, "target_scope_id"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	kind, err := optionalConfigString(entry, "backend_kind")
	if err != nil {
		return DiscoveryBackendFilter{}, err
	}
	f.BackendKind = normalizeBackendKind(kind)
	if f.Bucket, err = optionalConfigString(entry, "bucket"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.Key, err = optionalConfigString(entry, "key"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.Prefix, err = optionalConfigString(entry, "prefix"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.Region, err = optionalConfigString(entry, "region"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.StorageAccountName, err = optionalAliasedConfigString(entry, "storage_account_name", "storage_account"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.ContainerName, err = optionalAliasedConfigString(entry, "container_name", "container"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.Hostname, err = optionalConfigString(entry, "hostname"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.Organization, err = optionalConfigString(entry, "organization"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	if f.Workspace, err = optionalConfigString(entry, "workspace"); err != nil {
		return DiscoveryBackendFilter{}, err
	}
	return normalizeOneBackendFilter(f), nil
}

func normalizeOneBackendFilter(filter DiscoveryBackendFilter) DiscoveryBackendFilter {
	return DiscoveryBackendFilter{
		TargetScopeID:      strings.TrimSpace(filter.TargetScopeID),
		BackendKind:        normalizeBackendKind(string(filter.BackendKind)),
		Bucket:             strings.TrimSpace(filter.Bucket),
		Key:                strings.Trim(strings.TrimSpace(filter.Key), "/"),
		Prefix:             strings.TrimLeft(strings.TrimSpace(filter.Prefix), "/"),
		Region:             strings.ToLower(strings.TrimSpace(filter.Region)),
		StorageAccountName: strings.TrimSpace(filter.StorageAccountName),
		ContainerName:      strings.TrimSpace(filter.ContainerName),
		Hostname:           strings.ToLower(strings.TrimSpace(filter.Hostname)),
		Organization:       strings.TrimSpace(filter.Organization),
		Workspace:          strings.TrimSpace(filter.Workspace),
	}
}

func normalizedBackendFilters(filters []DiscoveryBackendFilter) []DiscoveryBackendFilter {
	normalized := make([]DiscoveryBackendFilter, 0, len(filters))
	seen := map[DiscoveryBackendFilter]struct{}{}
	for _, filter := range filters {
		item := normalizeOneBackendFilter(filter)
		if item == (DiscoveryBackendFilter{}) {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		normalized = append(normalized, item)
	}
	return normalized
}

func parseSeeds(raw any) ([]DiscoverySeed, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config discovery.seeds must be an array")
	}
	seeds := make([]DiscoverySeed, 0, len(items))
	for index, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("config discovery.seeds[%d] must be an object", index)
		}
		seed, err := parseOneSeed(entry)
		if err != nil {
			return nil, fmt.Errorf("config discovery.seeds[%d]: %w", index, err)
		}
		seeds = append(seeds, seed)
	}
	return seeds, nil
}

func parseOneSeed(entry map[string]any) (DiscoverySeed, error) {
	var seed DiscoverySeed
	var err error
	if seed.TargetScopeID, err = optionalConfigString(entry, "target_scope_id"); err != nil {
		return DiscoverySeed{}, err
	}
	kind, err := optionalConfigString(entry, "kind")
	if err != nil {
		return DiscoverySeed{}, err
	}
	seed.Kind = normalizeBackendKind(kind)
	if seed.Path, err = optionalConfigString(entry, "path"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Bucket, err = optionalConfigString(entry, "bucket"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Key, err = optionalConfigString(entry, "key"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Prefix, err = optionalConfigString(entry, "prefix"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Region, err = optionalConfigString(entry, "region"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.StorageAccountName, err = optionalAliasedConfigString(entry, "storage_account_name", "storage_account"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.ContainerName, err = optionalAliasedConfigString(entry, "container_name", "container"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Hostname, err = optionalConfigString(entry, "hostname"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Organization, err = optionalConfigString(entry, "organization"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.Workspace, err = optionalConfigString(entry, "workspace"); err != nil {
		return DiscoverySeed{}, err
	}
	if seed.VersionID, err = optionalConfigString(entry, "version_id"); err != nil {
		return DiscoverySeed{}, err
	}
	seed.TargetScopeID = strings.TrimSpace(seed.TargetScopeID)
	seed.Path = strings.TrimSpace(seed.Path)
	seed.Bucket = strings.TrimSpace(seed.Bucket)
	seed.Key = strings.TrimLeft(strings.TrimSpace(seed.Key), "/")
	seed.Prefix = strings.TrimLeft(strings.TrimSpace(seed.Prefix), "/")
	seed.Region = strings.ToLower(strings.TrimSpace(seed.Region))
	seed.StorageAccountName = strings.TrimSpace(seed.StorageAccountName)
	seed.ContainerName = strings.TrimSpace(seed.ContainerName)
	seed.Hostname = strings.ToLower(strings.TrimSpace(seed.Hostname))
	seed.Organization = strings.TrimSpace(seed.Organization)
	seed.Workspace = strings.TrimSpace(seed.Workspace)
	seed.VersionID = strings.TrimSpace(seed.VersionID)
	return seed, nil
}

func parseTargetScopes(raw any) ([]TargetScope, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("config target_scopes must be an array")
	}
	scopes := make([]TargetScope, 0, len(items))
	for index, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("config target_scopes[%d] must be an object", index)
		}
		scope, err := parseOneTargetScope(index, entry)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

func parseOneTargetScope(index int, entry map[string]any) (TargetScope, error) {
	scope := TargetScope{}
	var err error
	if scope.TargetScopeID, err = optionalConfigString(entry, "target_scope_id"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	scope.TargetScopeID = strings.TrimSpace(scope.TargetScopeID)
	if scope.TargetScopeID == "" {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d].target_scope_id must not be blank", index)
	}
	if scope.Provider, err = optionalConfigString(entry, "provider"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	scope.Provider = strings.ToLower(strings.TrimSpace(scope.Provider))
	if scope.DeploymentMode, err = optionalConfigString(entry, "deployment_mode"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	scope.DeploymentMode = strings.ToLower(strings.TrimSpace(scope.DeploymentMode))
	if scope.CredentialMode, err = optionalConfigString(entry, "credential_mode"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	scope.CredentialMode = strings.ToLower(strings.TrimSpace(scope.CredentialMode))
	if scope.RoleARN, err = optionalConfigString(entry, "role_arn"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	if strings.TrimSpace(scope.RoleARN) != scope.RoleARN {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d].role_arn must not have surrounding whitespace", index)
	}
	if scope.ExternalID, err = optionalConfigString(entry, "external_id"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	if strings.TrimSpace(scope.ExternalID) != scope.ExternalID {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d].external_id must not have surrounding whitespace", index)
	}
	if err := validateTargetScopeAuth(index, scope); err != nil {
		return TargetScope{}, err
	}
	if scope.AllowedRegions, err = optionalConfigStringList(entry, "allowed_regions"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	allowedBackends, err := optionalConfigStringList(entry, "allowed_backends")
	if err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	for i, kind := range allowedBackends {
		allowedBackends[i] = string(normalizeBackendKind(kind))
	}
	scope.AllowedBackends = allowedBackends
	if scope.AllowedHostnames, err = optionalConfigStringList(entry, "allowed_hostnames"); err != nil {
		return TargetScope{}, fmt.Errorf("config target_scopes[%d]: %w", index, err)
	}
	return scope, nil
}
