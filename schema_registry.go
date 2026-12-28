// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"sort"
	"strconv"
	"strings"

	"github.com/eshu-hq/eshu-sdk/terraformschema"
)

type registrySchemaResolver struct {
	registry         *terraformschema.Registry
	allowlist        *schemaResolver
	operatorOverride bool
}

func splitSchemaResourceType(resourceType string) (terraformschema.Kind, string) {
	trimmed := strings.TrimSpace(resourceType)
	if base, ok := strings.CutPrefix(trimmed, "data."); ok {
		return terraformschema.KindDataSource, strings.TrimSpace(base)
	}
	return terraformschema.KindResource, trimmed
}

func isWriteOnlyPath(attrPath string) bool {
	trimmed := strings.TrimSpace(attrPath)
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(trimmed, ".") {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(seg)), "_wo") {
			return true
		}
	}
	return false
}

// ResolveForProvider resolves a resource schema for the given provider and major version.
func (r *registrySchemaResolver) ResolveForProvider(providerSource string, majorVersion int, resourceType string) (terraformschema.ResolvedSchema, error) {
	if r == nil || r.registry == nil {
		return terraformschema.ResolvedSchema{Mode: terraformschema.ResolutionNotFound}, nil
	}
	kind, typeName := splitSchemaResourceType(resourceType)
	if typeName == "" {
		return terraformschema.ResolvedSchema{Mode: terraformschema.ResolutionNotFound}, nil
	}
	return r.registry.ResolveEntity(providerSource, majorVersion, kind, typeName)
}

func (r *registrySchemaResolver) resolveEntity(providerSource string, majorVersion int, resourceType string, fallbackAnyProvider bool) (terraformschema.ResolvedSchema, bool) {
	if r == nil || r.registry == nil {
		return terraformschema.ResolvedSchema{}, false
	}
	kind, typeName := splitSchemaResourceType(resourceType)
	if typeName == "" {
		return terraformschema.ResolvedSchema{}, false
	}
	resolved, err := r.registry.ResolveEntity(providerSource, majorVersion, kind, typeName)
	if err == nil && resolved.Mode != terraformschema.ResolutionNotFound {
		return resolved, true
	}
	if fallbackAnyProvider && strings.TrimSpace(providerSource) != "" {
		resolved, err = r.registry.ResolveEntity("", 0, kind, typeName)
		if err == nil && resolved.Mode != terraformschema.ResolutionNotFound {
			return resolved, true
		}
	}
	return terraformschema.ResolvedSchema{}, false
}

// IsSensitiveAttribute reports whether an attribute is sensitive across any bundled provider.
func (r *registrySchemaResolver) IsSensitiveAttribute(resourceType string, attributeKey string) bool {
	return r.IsSensitiveAttributeForProvider("", 0, resourceType, attributeKey)
}

// IsSensitiveAttributeForProvider reports whether an attribute is sensitive or write-only.
func (r *registrySchemaResolver) IsSensitiveAttributeForProvider(providerSource string, majorVersion int, resourceType string, attributeKey string) bool {
	if r == nil {
		return false
	}
	if isHardSensitiveStateAttribute(resourceType, attributeKey) || isWriteOnlyPath(attributeKey) {
		return true
	}
	if r.allowlist.IsSensitiveAttribute(resourceType, attributeKey) {
		return true
	}
	// Sensitivity always fails closed: if the named provider does not match a
	// bundle (e.g. legacy or custom alias), also check the union across bundled
	// providers so a sensitive or write-only attribute is never exposed.
	if resolved, ok := r.resolveEntity(providerSource, majorVersion, resourceType, true); ok {
		if found, redacted := walkResolvedBlockPath(resolved.Block, attributeKey); found && redacted {
			return true
		}
	}
	return false
}

// HasResourceType reports whether the resource type is known to the allowlist or registry.
func (r *registrySchemaResolver) HasResourceType(resourceType string) bool {
	return r.HasResourceTypeForProvider("", 0, resourceType)
}

// HasResourceTypeForProvider reports whether the resource type is known for the provider.
func (r *registrySchemaResolver) HasResourceTypeForProvider(providerSource string, majorVersion int, resourceType string) bool {
	if r == nil || isDeniedDriftResourceType(resourceType) {
		return false
	}
	if r.allowlist.HasResourceType(resourceType) {
		return true
	}
	_, ok := r.resolveEntity(providerSource, majorVersion, resourceType, false)
	return ok
}

// HasAttribute reports whether an attribute is allowed and non-sensitive.
func (r *registrySchemaResolver) HasAttribute(resourceType string, attributeKey string) bool {
	return r.HasAttributeForProvider("", 0, resourceType, attributeKey)
}

// HasAttributeForProvider reports whether an attribute is allowed and non-sensitive for the provider.
func (r *registrySchemaResolver) HasAttributeForProvider(providerSource string, majorVersion int, resourceType string, attributeKey string) bool {
	if r == nil || isDeniedDriftResourceType(resourceType) {
		return false
	}
	if r.IsSensitiveAttributeForProvider(providerSource, majorVersion, resourceType, attributeKey) {
		return false
	}
	kind, _ := splitSchemaResourceType(resourceType)
	if r.operatorOverride {
		if resolved, ok := r.resolveEntity(providerSource, majorVersion, resourceType, false); ok {
			if found, redacted := walkResolvedBlockPath(resolved.Block, attributeKey); found && !redacted {
				return true
			}
			// Never merge drift-allowlist composite prefix keys into a resource
			// type defined by ESHU_TERRAFORM_SCHEMA_DIR without allowlist leaf
			// path filtering.
			if r.allowlist.HasAttribute(resourceType, attributeKey) && !r.allowlist.IsAllowedPathPrefix(resourceType, attributeKey) {
				return true
			}
			return false
		}
		return r.allowlist.HasAttribute(resourceType, attributeKey)
	}
	// Embedded default mode: data sources stay strictly allowlist-gated (while
	// IsSensitiveAttribute still consults KindDataSource fail-closed), and
	// drift-allowlisted resource types keep their tight leaf allowlist.
	if kind == terraformschema.KindDataSource || r.allowlist.HasAllowedPaths(resourceType) {
		return r.allowlist.HasAttribute(resourceType, attributeKey)
	}
	if resolved, ok := r.resolveEntity(providerSource, majorVersion, resourceType, false); ok {
		found, redacted := walkResolvedBlockPath(resolved.Block, attributeKey)
		return found && !redacted
	}
	return r.allowlist.HasAttribute(resourceType, attributeKey)
}

// HasAllowedPaths reports whether leaf-path allowlist pruning applies to the resource type.
func (r *registrySchemaResolver) HasAllowedPaths(resourceType string) bool {
	if r == nil {
		return false
	}
	if r.operatorOverride {
		if _, ok := r.resolveEntity("", 0, resourceType, false); ok {
			return false
		}
		return r.allowlist.HasAllowedPaths(resourceType)
	}
	// Default embedded mode keeps state attribute emission strictly
	// drift-allowlist-gated across every resource type while HasResourceType,
	// HasAttribute, CoveredResourceTypes, and IsSensitiveAttribute still
	// consult the real embedded terraformschema registry.
	return true
}

// IsAllowedLeafPath reports whether a dotted attribute path is on the allowlist.
func (r *registrySchemaResolver) IsAllowedLeafPath(resourceType string, dotPath string) bool {
	if r == nil || !r.HasAllowedPaths(resourceType) {
		return false
	}
	return r.allowlist.IsAllowedLeafPath(resourceType, dotPath)
}

// IsAllowedPathPrefix reports whether a dotted path prefixes an allowlisted leaf.
func (r *registrySchemaResolver) IsAllowedPathPrefix(resourceType string, dotPath string) bool {
	if r == nil || !r.HasAllowedPaths(resourceType) {
		return false
	}
	return r.allowlist.IsAllowedPathPrefix(resourceType, dotPath)
}

// CoveredResourceTypes returns the sorted list of non-denied resource types covered by this resolver.
func (r *registrySchemaResolver) CoveredResourceTypes() []string {
	if r == nil {
		return nil
	}
	seen := map[string]struct{}{}
	for _, rt := range r.allowlist.CoveredResourceTypes() {
		if !isDeniedDriftResourceType(rt) {
			seen[rt] = struct{}{}
		}
	}
	if r.registry != nil {
		for _, rt := range r.registry.ResourceTypes() {
			if !isDeniedDriftResourceType(rt) {
				seen[rt] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for rt := range seen {
		out = append(out, rt)
	}
	sort.Strings(out)
	return out
}

// walkResolvedBlockPath follows a dotted attribute path through a resolved
// terraformschema.BlockSchema. redacted is true when any visited attribute or
// the reached attribute/block is sensitive, write-only, or contains one.
func walkResolvedBlockPath(b terraformschema.BlockSchema, attrPath string) (found, redacted bool) {
	segs := strings.Split(strings.TrimSpace(attrPath), ".")
	block := &b
	var nested map[string]terraformschema.AttributeSchema
	collection := ""
	containerRedacted := false
	for i := 0; i < len(segs); i++ {
		seg := strings.TrimSpace(segs[i])
		if seg == "" {
			return false, false
		}
		var attr terraformschema.AttributeSchema
		var ok bool
		if nested != nil {
			attr, ok = nested[seg]
		} else {
			attr, ok = block.Attributes[seg]
		}
		if !ok && nested == nil {
			if bt, isBlock := block.BlockTypes[seg]; isBlock {
				block, collection = &bt.Block, bt.NestingMode
				containerRedacted = bt.Block.ContainsSensitive || bt.Block.ContainsWriteOnly
				if i == len(segs)-1 {
					return true, redacted || containerRedacted
				}
				continue
			}
		}
		if !ok {
			if skipsCollectionIndex(collection, seg) {
				collection = ""
				if i == len(segs)-1 {
					return true, redacted || containerRedacted
				}
				continue
			}
			return false, false
		}
		redacted = redacted || attr.Sensitive || attr.WriteOnly
		if i == len(segs)-1 {
			return true, redacted || attr.ContainsSensitive || attr.ContainsWriteOnly
		}
		if attr.NestedType != nil {
			nested, collection = attr.NestedType.Attributes, attr.NestedType.NestingMode
			containerRedacted = attr.ContainsSensitive || attr.ContainsWriteOnly
			if nested == nil {
				nested = map[string]terraformschema.AttributeSchema{}
			}
			continue
		}
		if typeName, primitive := attr.Type.(string); primitive && typeName != "dynamic" {
			return false, false
		}
		return true, redacted
	}
	return false, false
}

func skipsCollectionIndex(nestingMode, seg string) bool {
	switch nestingMode {
	case "list", "set":
		_, err := strconv.Atoi(seg)
		return err == nil
	case "map":
		return true
	default:
		return false
	}
}
