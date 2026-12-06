// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/eshu-hq/eshu-sdk/factschema/identity"
)

// identityJoinKeys are scalar attribute names exempt from SchemaUnknown
// fail-closure so downstream drift and workload join queries retain native
// identifiers.
var identityJoinKeys = map[string]struct{}{
	"arn":       {},
	"id":        {},
	"name":      {},
	"self_link": {},
}

// ecsIdentityJoinKeys lists additional scalar attribute names exempt for ECS
// Terraform resource types (such as aws_ecs_service.cluster).
var ecsIdentityJoinKeys = map[string]struct{}{
	"cluster": {},
}

// ScopeLocatorHash returns the version-agnostic durable hash identifying one
// Terraform state-snapshot scope across both the state and config sides of the
// drift pipeline. It digests lowercased trimmed backendKind + "\x00" + trimmed
// locator, staying aligned byte-for-byte with scope.NewTerraformStateSnapshotScope.
func ScopeLocatorHash(backendKind BackendKind, locator string) string {
	kind := strings.ToLower(strings.TrimSpace(string(backendKind)))
	loc := strings.TrimSpace(locator)
	sum := sha256.Sum256([]byte(kind + "\x00" + loc))
	return hex.EncodeToString(sum[:])
}

// LocatorHash returns the per-version durable hash used to identify one exact
// Terraform state candidate (backend, locator, and S3 object version).
func LocatorHash(source StateKey) string {
	sum := sha256.Sum256([]byte(string(source.BackendKind) + "\x00" + source.Locator + "\x00" + source.VersionID))
	return hex.EncodeToString(sum[:])
}

func sourceURI(source StateKey) string {
	return fmt.Sprintf("terraform-state:%s:%s", normalizedBackendKind(source.BackendKind), ScopeLocatorHash(source.BackendKind, source.Locator))
}

func normalizedBackendKind(kind BackendKind) string {
	normalized := strings.ToLower(strings.TrimSpace(string(kind)))
	if normalized == "" {
		return string(BackendLocal)
	}
	return normalized
}

func stateFreshnessHintForIdentity(lineage string, serial int64) string {
	trimmed := strings.TrimSpace(lineage)
	if trimmed == "" {
		return "states=0"
	}
	return fmt.Sprintf("lineage=%s serial=%d", trimmed, serial)
}

func resourceAddress(resource resourceContext, instance instanceContext, instanceIndex int) string {
	prefix := ""
	if module := strings.TrimSpace(resource.Module); module != "" {
		prefix = module + "."
	}
	if strings.TrimSpace(resource.Mode) == "data" {
		prefix += "data."
	}
	address := prefix + strings.TrimSpace(resource.Type) + "." + strings.TrimSpace(resource.Name)
	if instance.HasIndexKey {
		return fmt.Sprintf("%s[key:%s]", address, instance.IndexKeyHash)
	}
	if instanceIndex > 0 {
		return fmt.Sprintf("%s[index:%d]", address, instanceIndex)
	}
	return address
}

func validateResourceIdentity(resource resourceContext) error {
	switch strings.TrimSpace(resource.Mode) {
	case "managed", "data":
	default:
		return fmt.Errorf("terraform state resource mode must be managed or data")
	}
	if strings.TrimSpace(resource.Type) == "" {
		return fmt.Errorf("terraform state resource type must not be blank")
	}
	if strings.TrimSpace(resource.Name) == "" {
		return fmt.Errorf("terraform state resource name must not be blank")
	}
	return nil
}

func instanceIndexHash(value any) string {
	return identity.StableID("TerraformStateInstanceIndexKey", map[string]any{
		"index_key": value,
	})
}

func isIdentityJoinKey(resourceType string, attributeKey string) bool {
	if _, ok := identityJoinKeys[attributeKey]; ok {
		return true
	}
	if strings.HasPrefix(strings.TrimSpace(resourceType), "aws_ecs_") {
		_, ok := ecsIdentityJoinKeys[attributeKey]
		return ok
	}
	return false
}

func providerFromResourceType(resourceType string) string {
	resourceType = strings.TrimSpace(resourceType)
	provider, _, found := strings.Cut(resourceType, "_")
	if !found || provider == "" {
		return ""
	}
	return provider
}

func (p *stateParser) classificationSchemaTrust(resourceType string, attributeKey string, scalar bool) SchemaTrust {
	trust := p.schemaTrust(resourceType, attributeKey)
	if trust == SchemaKnown {
		return trust
	}
	if !scalar {
		return trust
	}
	if isHardSensitiveStateAttribute(resourceType, attributeKey) {
		return trust
	}
	if !isIdentityJoinKey(resourceType, attributeKey) {
		return trust
	}
	return SchemaKnown
}
