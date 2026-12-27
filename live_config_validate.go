// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"net"
	"strings"
)

var forbiddenConfigCredentialKeys = map[string]struct{}{
	"token":             {},
	"secret":            {},
	"password":          {},
	"access_key":        {},
	"secret_key":        {},
	"secret_access_key": {},
	"api_key":           {},
	"private_key":       {},
	"client_secret":     {},
	"sas_token":         {},
	"sas_key":           {},
	"account_key":       {},
	"credentials":       {},
	"connection_string": {},
}

var forbiddenConfigCredentialSuffixes = []string{
	"_token",
	"_secret",
	"_password",
	"_access_key",
	"_secret_key",
	"_api_key",
	"_private_key",
	"_account_key",
	"_sas_key",
	"_credentials",
	"_connection_string",
}

func isForbiddenConfigCredentialKey(key string) (string, bool) {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
	if normalized == "" {
		return "", false
	}
	if _, forbidden := forbiddenConfigCredentialKeys[normalized]; forbidden {
		return normalized, true
	}
	for _, suffix := range forbiddenConfigCredentialSuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return normalized, true
		}
	}
	return normalized, false
}

func rejectConfigCredentialKeys(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if normalized, forbidden := isForbiddenConfigCredentialKey(key); forbidden {
				return fmt.Errorf("config must not contain credential key %q", normalized)
			}
			if err := rejectConfigCredentialKeys(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := rejectConfigCredentialKeys(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateS3Locator(locator string) error {
	rest, ok := strings.CutPrefix(locator, "s3://")
	if !ok {
		return fmt.Errorf("s3 state locator must start with s3://")
	}
	bucket, stateKey, ok := strings.Cut(rest, "/")
	if !ok || strings.TrimSpace(bucket) == "" || strings.TrimSpace(stateKey) == "" {
		return fmt.Errorf("s3 state locator must include bucket and key")
	}
	if strings.HasSuffix(stateKey, "/") {
		return fmt.Errorf("s3 state locator must name an exact object")
	}
	return nil
}

func validateGCSLocator(locator string) error {
	rest, ok := strings.CutPrefix(locator, "gs://")
	if !ok {
		return fmt.Errorf("gcs state locator must start with gs://")
	}
	bucket, object, ok := strings.Cut(rest, "/")
	if !ok || strings.TrimSpace(bucket) == "" || strings.TrimSpace(object) == "" {
		return fmt.Errorf("gcs state locator must include bucket and object")
	}
	if strings.HasSuffix(object, "/") {
		return fmt.Errorf("gcs state locator must name an exact object")
	}
	return nil
}

func validateAzureRMLocator(locator string) error {
	rest, ok := strings.CutPrefix(locator, "azurerm://")
	if !ok {
		return fmt.Errorf("azurerm state locator must start with azurerm://")
	}
	account, afterAccount, ok := strings.Cut(rest, "/")
	if !ok || !isValidAzureStorageAccount(account) {
		return fmt.Errorf("azurerm state locator must include a valid lowercase storage account name (3-24 alphanumeric characters)")
	}
	container, key, ok := strings.Cut(afterAccount, "/")
	if !ok || strings.TrimSpace(container) == "" || strings.TrimSpace(key) == "" {
		return fmt.Errorf("azurerm state locator must include storage account, container, and key")
	}
	if strings.HasSuffix(key, "/") {
		return fmt.Errorf("azurerm state locator must name an exact object")
	}
	return nil
}

func isValidAzureStorageAccount(name string) bool {
	if len(name) < 3 || len(name) > 24 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func validateRemoteLocator(locator string) error {
	rest, ok := strings.CutPrefix(locator, "tfe://")
	if !ok {
		return fmt.Errorf("remote state locator must start with tfe://")
	}
	hostname, afterHost, ok := strings.Cut(rest, "/")
	if !ok || validateTFEHostname(hostname) != nil {
		return fmt.Errorf("remote state locator must include a valid hostname")
	}
	org, workspace, ok := strings.Cut(afterHost, "/")
	if !ok || strings.TrimSpace(org) == "" || strings.TrimSpace(workspace) == "" ||
		strings.Contains(org, "/") || strings.Contains(workspace, "/") {
		return fmt.Errorf("remote state locator must include organization and workspace")
	}
	return nil
}

func validateTFEHostname(hostname string) error {
	trimmed := strings.TrimSpace(hostname)
	if trimmed == "" || trimmed != hostname {
		return fmt.Errorf("tfe hostname must not be blank or have surrounding whitespace")
	}
	if strings.ContainsAny(trimmed, "@/?#\\ ") || strings.Contains(trimmed, "://") {
		return fmt.Errorf("tfe hostname must be a bare host without scheme, credentials, or path")
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "" {
		return fmt.Errorf("tfe hostname must not be blank")
	}
	if _, denied := metadataHosts[lower]; denied {
		return fmt.Errorf("tfe hostname must not target instance metadata")
	}
	if ip := net.ParseIP(lower); ip != nil && ip.IsLinkLocalUnicast() {
		return fmt.Errorf("tfe hostname must not target instance metadata")
	}
	return nil
}

func validateTargetScopeAuth(index int, scope TargetScope) error {
	switch scope.CredentialMode {
	case "":
		if scope.DeploymentMode == "central" {
			return fmt.Errorf("config target_scopes[%d] central deployment requires credential_mode %q", index, CredentialModeCentralAssumeRole)
		}
		if scope.RoleARN != "" || scope.ExternalID != "" {
			return fmt.Errorf("config target_scopes[%d] role_arn and external_id require credential_mode %q", index, CredentialModeCentralAssumeRole)
		}
	case CredentialModeLocalWorkloadIdentity:
		if scope.DeploymentMode == "central" {
			return fmt.Errorf("config target_scopes[%d] central deployment requires credential_mode %q", index, CredentialModeCentralAssumeRole)
		}
		if scope.RoleARN != "" || scope.ExternalID != "" {
			return fmt.Errorf("config target_scopes[%d] role_arn and external_id are unsupported for %q", index, CredentialModeLocalWorkloadIdentity)
		}
	case CredentialModeCentralAssumeRole:
		if scope.DeploymentMode != "" && scope.DeploymentMode != "central" {
			return fmt.Errorf("config target_scopes[%d] %q requires deployment_mode \"central\"", index, CredentialModeCentralAssumeRole)
		}
		if !isValidIAMRoleARN(scope.RoleARN) {
			return fmt.Errorf("config target_scopes[%d] valid role_arn is required for %q", index, CredentialModeCentralAssumeRole)
		}
	default:
		return fmt.Errorf("config target_scopes[%d] credential_mode %q is unsupported", index, scope.CredentialMode)
	}
	return nil
}

func isValidIAMRoleARN(roleARN string) bool {
	if roleARN == "" || strings.TrimSpace(roleARN) != roleARN {
		return false
	}
	if !strings.HasPrefix(roleARN, "arn:") {
		return false
	}
	parts := strings.SplitN(roleARN, ":", 6)
	if len(parts) != 6 {
		return false
	}
	return parts[1] != "" && parts[2] == "iam" && parts[3] == "" && parts[4] != "" && strings.HasPrefix(parts[5], "role/") && len(parts[5]) > len("role/")
}

func optionalConfigString(entry map[string]any, key string) (string, error) {
	raw, ok := entry[key]
	if !ok || raw == nil {
		return "", nil
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%q must be a string", key)
	}
	return value, nil
}

func optionalAliasedConfigString(entry map[string]any, canonicalKey, aliasKey string) (string, error) {
	canonical, err := optionalConfigString(entry, canonicalKey)
	if err != nil {
		return "", err
	}
	alias, err := optionalConfigString(entry, aliasKey)
	if err != nil {
		return "", err
	}
	cTrim := strings.TrimSpace(canonical)
	aTrim := strings.TrimSpace(alias)
	if cTrim != "" && aTrim != "" && cTrim != aTrim {
		return "", fmt.Errorf("conflicting values for %q and %q", canonicalKey, aliasKey)
	}
	if cTrim != "" {
		return canonical, nil
	}
	return alias, nil
}

func optionalConfigStringList(entry map[string]any, key string) ([]string, error) {
	raw, ok := entry[key]
	if !ok || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("%q must be an array of strings", key)
	}
	values := make([]string, 0, len(items))
	for _, item := range items {
		value, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%q must be an array of strings", key)
		}
		values = append(values, strings.ToLower(strings.TrimSpace(value)))
	}
	return values, nil
}
