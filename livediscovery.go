// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"
)

// candidateFromSeed resolves one exact candidate from one operator seed across
// local, s3, gcs, azurerm, and remote (cloud alias) backends.
func candidateFromSeed(seed DiscoverySeed) (DiscoveryCandidate, error) {
	kind := normalizeBackendKind(string(seed.Kind))
	switch kind {
	case BackendLocal:
		if seed.Path == "" {
			return DiscoveryCandidate{}, fmt.Errorf("local path must not be blank")
		}
		if !strings.HasPrefix(seed.Path, "/") {
			return DiscoveryCandidate{}, fmt.Errorf("local path must be absolute")
		}
		if seed.VersionID != "" {
			return DiscoveryCandidate{}, fmt.Errorf("local version_id is unsupported")
		}
		return DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendLocal, Locator: seed.Path},
			TargetScopeID: seed.TargetScopeID,
		}, nil
	case BackendS3:
		if seed.Bucket == "" {
			return DiscoveryCandidate{}, fmt.Errorf("s3 bucket must not be blank")
		}
		if seed.Key == "" {
			return DiscoveryCandidate{}, fmt.Errorf("s3 key must not be blank")
		}
		if strings.HasSuffix(seed.Key, "/") {
			return DiscoveryCandidate{}, fmt.Errorf("s3 key must name an exact object")
		}
		if seed.Region == "" {
			return DiscoveryCandidate{}, fmt.Errorf("s3 region must not be blank")
		}
		return DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendS3,
				Locator:     "s3://" + seed.Bucket + "/" + seed.Key,
				VersionID:   seed.VersionID,
			},
			TargetScopeID: seed.TargetScopeID,
			Region:        seed.Region,
		}, nil
	case BackendGCS:
		if seed.Bucket == "" {
			return DiscoveryCandidate{}, fmt.Errorf("gcs bucket must not be blank")
		}
		object := joinSeedObject(seed.Prefix, seed.Key)
		if object == "" {
			return DiscoveryCandidate{}, fmt.Errorf("gcs key must not be blank")
		}
		if strings.HasSuffix(object, "/") {
			return DiscoveryCandidate{}, fmt.Errorf("gcs key must name an exact object")
		}
		return DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendGCS,
				Locator:     "gs://" + seed.Bucket + "/" + object,
				VersionID:   seed.VersionID,
			},
			TargetScopeID: seed.TargetScopeID,
		}, nil
	case BackendAzureRM:
		if !isValidAzureStorageAccount(seed.StorageAccountName) {
			return DiscoveryCandidate{}, fmt.Errorf("azurerm storage_account_name must be 3-24 lowercase alphanumeric characters")
		}
		if seed.ContainerName == "" {
			return DiscoveryCandidate{}, fmt.Errorf("azurerm container_name must not be blank")
		}
		object := joinSeedObject(seed.Prefix, seed.Key)
		if object == "" {
			return DiscoveryCandidate{}, fmt.Errorf("azurerm key must not be blank")
		}
		if strings.HasSuffix(object, "/") {
			return DiscoveryCandidate{}, fmt.Errorf("azurerm key must name an exact object")
		}
		return DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendAzureRM,
				Locator:     "azurerm://" + seed.StorageAccountName + "/" + seed.ContainerName + "/" + object,
				VersionID:   seed.VersionID,
			},
			TargetScopeID: seed.TargetScopeID,
		}, nil
	case BackendRemote:
		hostname := strings.ToLower(strings.TrimSpace(seed.Hostname))
		if hostname == "" {
			hostname = DefaultTFEHostname
		}
		if err := validateTFEHostname(hostname); err != nil {
			return DiscoveryCandidate{}, err
		}
		if seed.Organization == "" || strings.Contains(seed.Organization, "/") {
			return DiscoveryCandidate{}, fmt.Errorf("remote organization must not be blank")
		}
		if seed.Workspace == "" || strings.Contains(seed.Workspace, "/") {
			return DiscoveryCandidate{}, fmt.Errorf("remote workspace must not be blank")
		}
		return DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendRemote,
				Locator:     "tfe://" + hostname + "/" + seed.Organization + "/" + seed.Workspace,
				VersionID:   seed.VersionID,
			},
			TargetScopeID: seed.TargetScopeID,
			Hostname:      hostname,
		}, nil
	case "":
		return DiscoveryCandidate{}, fmt.Errorf("kind must not be blank")
	default:
		return DiscoveryCandidate{}, fmt.Errorf("kind %q is unsupported", seed.Kind)
	}
}

func joinSeedObject(prefix, key string) string {
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	k := strings.TrimLeft(strings.TrimSpace(key), "/")
	switch {
	case p == "":
		return k
	case k == "":
		return p
	default:
		return p + "/" + k
	}
}

func candidateHostname(candidate DiscoveryCandidate) string {
	if host := strings.ToLower(strings.TrimSpace(candidate.Hostname)); host != "" {
		return host
	}
	if rest, ok := strings.CutPrefix(candidate.State.Locator, "tfe://"); ok {
		host, _, _ := strings.Cut(rest, "/")
		return strings.ToLower(strings.TrimSpace(host))
	}
	return ""
}

// resolveTargetScopeID binds one candidate to one configured target scope.
func resolveTargetScopeID(scopes []TargetScope, candidate DiscoveryCandidate) (string, error) {
	if err := candidate.Validate(); err != nil {
		return "", err
	}
	targetScopeID := strings.TrimSpace(candidate.TargetScopeID)
	if targetScopeID != "" {
		for _, scope := range scopes {
			if scope.TargetScopeID != targetScopeID {
				continue
			}
			if !targetScopeAllowsCandidate(scope, candidate) {
				return "", fmt.Errorf(
					"terraform state candidate is outside target_scope_id %q allowlist",
					targetScopeID,
				)
			}
			return targetScopeID, nil
		}
		return "", fmt.Errorf("terraform state target_scope_id %q is unknown", targetScopeID)
	}
	if len(scopes) == 0 {
		return "", nil
	}
	var matched *TargetScope
	for index := range scopes {
		if !targetScopeAllowsCandidate(scopes[index], candidate) {
			continue
		}
		if matched != nil {
			return "", fmt.Errorf(
				"terraform state candidate has ambiguous target_scope_id for backend %q region %q",
				candidate.State.BackendKind,
				candidate.Region,
			)
		}
		matched = &scopes[index]
	}
	if matched == nil {
		return "", fmt.Errorf(
			"terraform state candidate does not match any configured target_scope_id for backend %q region %q",
			candidate.State.BackendKind,
			candidate.Region,
		)
	}
	return matched.TargetScopeID, nil
}

// targetScopeAllowsCandidate enforces backend allowlist on all backends,
// region allowlist on S3 only, and hostname allowlist on remote/cloud only.
func targetScopeAllowsCandidate(scope TargetScope, candidate DiscoveryCandidate) bool {
	kind := normalizeBackendKind(string(candidate.State.BackendKind))
	if !backendListAllows(scope.AllowedBackends, kind) {
		return false
	}
	if kind == BackendS3 && !stringListAllows(scope.AllowedRegions, candidate.Region) {
		return false
	}
	if kind == BackendRemote && !stringListAllows(scope.AllowedHostnames, candidateHostname(candidate)) {
		return false
	}
	return true
}

func backendListAllows(values []string, want BackendKind) bool {
	if len(values) == 0 {
		return true
	}
	for _, value := range values {
		if normalizeBackendKind(value) == want {
			return true
		}
	}
	return false
}

func stringListAllows(values []string, want string) bool {
	if len(values) == 0 {
		return true
	}
	want = strings.ToLower(strings.TrimSpace(want))
	for _, value := range values {
		if strings.ToLower(strings.TrimSpace(value)) == want {
			return true
		}
	}
	return false
}

// ResolveLiveCandidates turns parsed discovery into exact candidates plus
// backend listing filters that still need a remote list round trip.
func ResolveLiveCandidates(live LiveConfig) ([]DiscoveryCandidate, []DiscoveryBackendFilter, error) {
	candidates := []DiscoveryCandidate{}
	listings := []DiscoveryBackendFilter{}
	seen := map[string]struct{}{}
	add := func(candidate DiscoveryCandidate) error {
		if err := candidate.Validate(); err != nil {
			return err
		}
		scopeID, err := resolveTargetScopeID(live.TargetScopes, candidate)
		if err != nil {
			return err
		}
		candidate.TargetScopeID = scopeID
		key := liveCandidateKey(candidate)
		if _, ok := seen[key]; ok {
			return nil
		}
		seen[key] = struct{}{}
		candidates = append(candidates, candidate)
		return nil
	}
	for index, seed := range live.Seeds {
		candidate, err := candidateFromSeed(seed)
		if err != nil {
			return nil, nil, fmt.Errorf("terraform state seed %d: %w", index, err)
		}
		if err := add(candidate); err != nil {
			return nil, nil, fmt.Errorf("terraform state seed %d: %w", index, err)
		}
	}
	for index, rawFilter := range live.BackendFilters {
		filter := normalizeOneBackendFilter(rawFilter)
		if filter.BackendKind == "" {
			filter.BackendKind = BackendS3
		}
		exactCand, isListing, err := resolveBackendFilter(filter)
		if err != nil {
			return nil, nil, fmt.Errorf("terraform state backend filter %d: %w", index, err)
		}
		if isListing {
			listings = append(listings, filter)
			continue
		}
		if err := add(exactCand); err != nil {
			return nil, nil, fmt.Errorf("terraform state backend filter %d: %w", index, err)
		}
	}
	if len(candidates) == 0 && len(listings) == 0 {
		return nil, nil, fmt.Errorf("terraform state discovery names no state source: configure seeds or backend filters")
	}
	return candidates, listings, nil
}

func resolveBackendFilter(filter DiscoveryBackendFilter) (DiscoveryCandidate, bool, error) {
	switch filter.BackendKind {
	case BackendLocal:
		return DiscoveryCandidate{}, false, fmt.Errorf("local discovery needs an explicit operator seed")
	case BackendS3:
		if filter.Bucket == "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("bucket must not be blank")
		}
		if filter.Region == "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("region must not be blank")
		}
		if filter.Key != "" && filter.Prefix != "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("filter must not set both key and prefix")
		}
		if filter.Key == "" {
			return DiscoveryCandidate{}, true, nil
		}
		return DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendS3, Locator: "s3://" + filter.Bucket + "/" + filter.Key},
			TargetScopeID: filter.TargetScopeID,
			Region:        filter.Region,
		}, false, nil
	case BackendGCS:
		if filter.Bucket == "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("gcs bucket must not be blank")
		}
		if filter.Key != "" && filter.Prefix != "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("filter must not set both key and prefix")
		}
		if filter.Key == "" {
			return DiscoveryCandidate{}, true, nil
		}
		return DiscoveryCandidate{
			State:         StateKey{BackendKind: BackendGCS, Locator: "gs://" + filter.Bucket + "/" + filter.Key},
			TargetScopeID: filter.TargetScopeID,
		}, false, nil
	case BackendAzureRM:
		if !isValidAzureStorageAccount(filter.StorageAccountName) {
			return DiscoveryCandidate{}, false, fmt.Errorf("azurerm storage_account_name must be 3-24 lowercase alphanumeric characters")
		}
		if filter.ContainerName == "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("azurerm container_name must not be blank")
		}
		if filter.Key != "" && filter.Prefix != "" {
			return DiscoveryCandidate{}, false, fmt.Errorf("filter must not set both key and prefix")
		}
		if filter.Key == "" {
			return DiscoveryCandidate{}, true, nil
		}
		return DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendAzureRM,
				Locator:     "azurerm://" + filter.StorageAccountName + "/" + filter.ContainerName + "/" + filter.Key,
			},
			TargetScopeID: filter.TargetScopeID,
		}, false, nil
	case BackendRemote:
		hostname := filter.Hostname
		if hostname == "" {
			hostname = DefaultTFEHostname
		}
		if err := validateTFEHostname(hostname); err != nil {
			return DiscoveryCandidate{}, false, err
		}
		if filter.Organization == "" || strings.Contains(filter.Organization, "/") {
			return DiscoveryCandidate{}, false, fmt.Errorf("remote organization must not be blank")
		}
		if filter.Workspace == "" {
			return DiscoveryCandidate{}, true, nil
		}
		if strings.Contains(filter.Workspace, "/") {
			return DiscoveryCandidate{}, false, fmt.Errorf("remote workspace must not contain '/'")
		}
		return DiscoveryCandidate{
			State: StateKey{
				BackendKind: BackendRemote,
				Locator:     "tfe://" + hostname + "/" + filter.Organization + "/" + filter.Workspace,
			},
			TargetScopeID: filter.TargetScopeID,
			Hostname:      hostname,
		}, false, nil
	default:
		return DiscoveryCandidate{}, false, fmt.Errorf("kind %q is unsupported", filter.BackendKind)
	}
}
