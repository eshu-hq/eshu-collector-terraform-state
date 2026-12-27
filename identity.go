// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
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
	normalized := string(normalizeBackendKind(string(kind)))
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
	if module := normalizeModuleAddress(resource.Module); module != "" {
		prefix = module + "."
	}
	if strings.TrimSpace(resource.Mode) == "data" {
		prefix += "data."
	}
	address := prefix + strings.TrimSpace(resource.Type) + "." + strings.TrimSpace(resource.Name)
	deposed := strings.TrimSpace(instance.Deposed)
	switch {
	case instance.HasIndexKey && deposed != "":
		return fmt.Sprintf("%s[key:%s:deposed:%s]", address, instance.IndexKeyHash, instanceDeposedHash(deposed))
	case instance.HasIndexKey:
		return fmt.Sprintf("%s[key:%s]", address, instance.IndexKeyHash)
	case deposed != "":
		return fmt.Sprintf("%s[deposed:%s]", address, instanceDeposedHash(deposed))
	case instanceIndex > 0:
		return fmt.Sprintf("%s[index:%d]", address, instanceIndex)
	default:
		return address
	}
}

func instanceDeposedHash(deposed string) string {
	return identity.StableID("TerraformStateInstanceDeposedKey", map[string]any{
		"deposed": deposed,
	})
}

// normalizeModuleAddress preserves plain and numeric-count module paths
// (e.g. module.network.module.vpc, module.foo[0]) while hashing bracketed
// string for_each keys (e.g. module.tenants["tenant-alpha@example.com"] ->
// module.tenants[key:<hash>]) so raw tenant/PII keys never leak into facts.
func normalizeModuleAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.ContainsRune(trimmed, '[') {
		return trimmed
	}
	var out strings.Builder
	out.Grow(len(trimmed))
	rest := trimmed
	for len(rest) > 0 {
		openIdx := strings.IndexByte(rest, '[')
		if openIdx < 0 {
			out.WriteString(rest)
			break
		}
		out.WriteString(rest[:openIdx])
		inner, after, closed := scanBracketSegment(rest[openIdx+1:])
		if !closed {
			out.WriteString("[key:")
			out.WriteString(instanceIndexHash(rest[openIdx:]))
			out.WriteByte(']')
			break
		}
		switch {
		case isNumericIndex(inner), isHashedBracketKey(inner):
			out.WriteByte('[')
			out.WriteString(inner)
			out.WriteByte(']')
		default:
			key := unquoteModuleKey(inner)
			out.WriteString("[key:")
			out.WriteString(instanceIndexHash(key))
			out.WriteByte(']')
		}
		rest = after
	}
	return out.String()
}

func scanBracketSegment(s string) (inner, after string, closed bool) {
	if strings.HasPrefix(s, `"`) {
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				if i+1 >= len(s) {
					return "", "", false
				}
				if s[i+1] == ']' {
					return s[:i+1], s[i+2:], true
				}
				if closeIdx := strings.IndexByte(s[i+1:], ']'); closeIdx >= 0 {
					end := i + 1 + closeIdx
					return s[:end], s[end+1:], true
				}
				return "", "", false
			}
		}
		return "", "", false
	}
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx < 0 {
		return "", "", false
	}
	return s[:closeIdx], s[closeIdx+1:], true
}

func isNumericIndex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHashedBracketKey(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "key:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func unquoteModuleKey(inner string) string {
	if len(inner) >= 2 && inner[0] == '"' && inner[len(inner)-1] == '"' {
		if unquoted, err := strconv.Unquote(inner); err == nil {
			return unquoted
		}
	}
	return inner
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

func schemaResourceTypeKey(resource resourceContext) string {
	rt := strings.TrimSpace(resource.Type)
	if rt == "" {
		return ""
	}
	if strings.TrimSpace(resource.Mode) == "data" {
		return "data." + rt
	}
	return rt
}

func isIdentityJoinKey(resourceType string, attributeKey string) bool {
	if _, ok := identityJoinKeys[attributeKey]; ok {
		return true
	}
	normalizedType := strings.TrimPrefix(strings.TrimSpace(resourceType), "data.")
	if strings.HasPrefix(normalizedType, "aws_ecs_") {
		_, ok := ecsIdentityJoinKeys[attributeKey]
		return ok
	}
	return false
}

func providerFromResourceType(resourceType string) string {
	resourceType = strings.TrimPrefix(strings.TrimSpace(resourceType), "data.")
	provider, _, found := strings.Cut(resourceType, "_")
	if !found || provider == "" {
		return ""
	}
	return provider
}

func (p *stateParser) classificationSchemaTrustForProvider(providerSource string, resourceType string, attributeKey string, scalar bool, nonNil bool) SchemaTrust {
	trust := p.schemaTrustForProvider(providerSource, resourceType, attributeKey)
	if trust == SchemaKnown {
		if filter, ok := p.options.SchemaResolver.(SchemaAttributePathFilter); ok && filter.HasAllowedPaths(resourceType) {
			if scalar && nonNil {
				if !filter.IsAllowedLeafPath(resourceType, attributeKey) {
					trust = SchemaUnknown
				}
			} else if !filter.IsAllowedLeafPath(resourceType, attributeKey) && !filter.IsAllowedPathPrefix(resourceType, attributeKey) {
				trust = SchemaUnknown
			}
		}
	}
	if trust == SchemaKnown {
		return trust
	}
	if !scalar {
		return trust
	}
	if p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, attributeKey) {
		return trust
	}
	if !isIdentityJoinKey(resourceType, attributeKey) {
		return trust
	}
	return SchemaKnown
}
