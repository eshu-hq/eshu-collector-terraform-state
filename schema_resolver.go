// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"os"
	"sort"
	"strings"

	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
	"github.com/eshu-hq/eshu-sdk/terraformschema"
)

const (
	// CompositeCaptureSkipReasonSchemaUnknown records a composite attribute not covered by schema.
	CompositeCaptureSkipReasonSchemaUnknown = "schema_unknown"
	// CompositeCaptureSkipReasonWalkerError records a composite attribute whose JSON shape mismatched schema.
	CompositeCaptureSkipReasonWalkerError = "shape_mismatch"
	// CompositeCaptureSkipReasonSensitiveSource records a composite attribute classified as sensitive.
	CompositeCaptureSkipReasonSensitiveSource = "known_sensitive_key"
	// CompositeCaptureSkipReasonUnknownRuleSet records a composite attribute skipped without initialized rules.
	CompositeCaptureSkipReasonUnknownRuleSet = "unknown_rule_set"
	// CompositeCaptureSkipReasonUnknownFieldKind records a composite attribute skipped with an unknown kind.
	CompositeCaptureSkipReasonUnknownFieldKind = "unknown_field_kind"
)

// ProviderSchemaResolver answers whether a Terraform state resource or data
// source attribute is covered by a loaded provider schema.
type ProviderSchemaResolver interface {
	HasAttribute(resourceType string, attributeKey string) bool
}

// ProviderAwareSchemaResolver resolves Terraform resource and data-source
// schemas scoped to a provider source address (such as a state resource's
// `provider["registry.terraform.io/hashicorp/aws"]` value) and optional provider
// major version (0 selects union fallback across all bundled majors, OR-ing
// sensitive and write-only flags fail-closed).
type ProviderAwareSchemaResolver interface {
	ResolveForProvider(providerSource string, majorVersion int, resourceType string) (terraformschema.ResolvedSchema, error)
	HasAttributeForProvider(providerSource string, majorVersion int, resourceType string, attributeKey string) bool
	HasResourceTypeForProvider(providerSource string, majorVersion int, resourceType string) bool
	IsSensitiveAttributeForProvider(providerSource string, majorVersion int, resourceType string, attributeKey string) bool
}

// SchemaResourceTypeReporter answers whether the resolver covers a resource type.
type SchemaResourceTypeReporter interface {
	HasResourceType(resourceType string) bool
}

// SchemaResourceTypeLister enumerates covered resource types.
type SchemaResourceTypeLister interface {
	CoveredResourceTypes() []string
}

// SchemaSensitiveAttributeReporter reports whether a loaded provider schema
// explicitly marks a resource or data-source attribute (or any nested field
// inside it) as sensitive or write-only.
type SchemaSensitiveAttributeReporter interface {
	IsSensitiveAttribute(resourceType string, attributeKey string) bool
}

// SchemaAttributePathFilter restricts composite attribute emission to explicit
// allowlisted leaf dot-paths when a resource type is governed by the drift
// allowlist rather than an operator-supplied schema override.
type SchemaAttributePathFilter interface {
	HasAllowedPaths(resourceType string) bool
	IsAllowedLeafPath(resourceType string, dotPath string) bool
	IsAllowedPathPrefix(resourceType string, dotPath string) bool
}

// driftAttributeDenyTypes excludes resource types from allowlisted attribute
// emission even when the contracts allowlist covers them.
var driftAttributeDenyTypes = map[string]bool{
	"aws_iam_policy": true,
}

func isDeniedDriftResourceType(resourceType string) bool {
	trimmed := strings.TrimSpace(resourceType)
	return driftAttributeDenyTypes[trimmed] || driftAttributeDenyTypes[strings.TrimPrefix(trimmed, "data.")]
}

type schemaResolver struct {
	stateAttributes     map[string]map[string]struct{}
	sensitiveAttributes map[string]map[string]struct{}
	allowedLeafPaths    map[string]map[string]struct{}
	allowedPathPrefixes map[string]map[string]struct{}
}

// NewDriftAllowlistSchemaResolver returns a read-only ProviderSchemaResolver
// seeded from the contract drift allowlist (tfstatev1.DriftAllowlistFor) and
// the runtime compute drift keys, excluding hard-sensitive deny types.
func NewDriftAllowlistSchemaResolver() ProviderSchemaResolver {
	attrs := map[string]map[string]struct{}{}
	leafPaths := map[string]map[string]struct{}{}
	pathPrefixes := map[string]map[string]struct{}{}
	addPath := func(resourceType, dotPath string) {
		resourceType = strings.TrimSpace(resourceType)
		dotPath = strings.TrimSpace(dotPath)
		if resourceType == "" || dotPath == "" || isDeniedDriftResourceType(resourceType) {
			return
		}
		head, _, _ := strings.Cut(dotPath, ".")
		if head == "" {
			return
		}
		set, ok := attrs[resourceType]
		if !ok {
			set = map[string]struct{}{}
			attrs[resourceType] = set
		}
		set[head] = struct{}{}

		leaves, ok := leafPaths[resourceType]
		if !ok {
			leaves = map[string]struct{}{}
			leafPaths[resourceType] = leaves
		}
		leaves[dotPath] = struct{}{}

		for rest := dotPath; ; {
			idx := strings.LastIndexByte(rest, '.')
			if idx < 0 {
				break
			}
			rest = rest[:idx]
			prefixes, ok := pathPrefixes[resourceType]
			if !ok {
				prefixes = map[string]struct{}{}
				pathPrefixes[resourceType] = prefixes
			}
			prefixes[rest] = struct{}{}
		}
	}
	for _, resourceType := range tfstatev1.DriftAllowlistResourceTypes() {
		if isDeniedDriftResourceType(resourceType) {
			continue
		}
		for _, path := range tfstatev1.DriftAllowlistFor(resourceType) {
			addPath(resourceType, path)
		}
	}
	for _, key := range []string{"image_uri", "version", "package_type"} {
		addPath("aws_lambda_function", key)
	}
	return &schemaResolver{
		stateAttributes:     attrs,
		allowedLeafPaths:    leafPaths,
		allowedPathPrefixes: pathPrefixes,
	}
}

// HasAttribute reports whether the allowlist contains a non-sensitive attribute key.
func (r *schemaResolver) HasAttribute(resourceType string, attributeKey string) bool {
	if r == nil {
		return false
	}
	if r.IsSensitiveAttribute(resourceType, attributeKey) {
		return false
	}
	attrs, ok := r.stateAttributes[strings.TrimSpace(resourceType)]
	if !ok {
		return false
	}
	_, ok = attrs[strings.TrimSpace(attributeKey)]
	return ok
}

// IsSensitiveAttribute reports whether an attribute is marked sensitive or write-only.
func (r *schemaResolver) IsSensitiveAttribute(resourceType string, attributeKey string) bool {
	if r == nil {
		return false
	}
	if isHardSensitiveStateAttribute(resourceType, attributeKey) || isWriteOnlyPath(attributeKey) {
		return true
	}
	attrs, ok := r.sensitiveAttributes[strings.TrimSpace(resourceType)]
	if !ok {
		return false
	}
	_, ok = attrs[strings.TrimSpace(attributeKey)]
	return ok
}

// HasResourceType reports whether the resource type exists in the allowlist.
func (r *schemaResolver) HasResourceType(resourceType string) bool {
	if r == nil {
		return false
	}
	_, ok := r.stateAttributes[strings.TrimSpace(resourceType)]
	return ok
}

// HasAllowedPaths reports whether leaf-path allowlist entries exist for the resource type.
func (r *schemaResolver) HasAllowedPaths(resourceType string) bool {
	if r == nil {
		return false
	}
	_, ok := r.allowedLeafPaths[strings.TrimSpace(resourceType)]
	return ok
}

// IsAllowedLeafPath reports whether dotPath is an allowlisted leaf for the resource type.
func (r *schemaResolver) IsAllowedLeafPath(resourceType string, dotPath string) bool {
	if r == nil {
		return false
	}
	leaves, ok := r.allowedLeafPaths[strings.TrimSpace(resourceType)]
	if !ok {
		return false
	}
	_, ok = leaves[strings.TrimSpace(dotPath)]
	return ok
}

// IsAllowedPathPrefix reports whether dotPath prefixes an allowlisted leaf for the resource type.
func (r *schemaResolver) IsAllowedPathPrefix(resourceType string, dotPath string) bool {
	if r == nil {
		return false
	}
	prefixes, ok := r.allowedPathPrefixes[strings.TrimSpace(resourceType)]
	if !ok {
		return false
	}
	_, ok = prefixes[strings.TrimSpace(dotPath)]
	return ok
}

// CoveredResourceTypes returns the sorted list of resource types in the allowlist.
func (r *schemaResolver) CoveredResourceTypes() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.stateAttributes))
	for resourceType := range r.stateAttributes {
		out = append(out, resourceType)
	}
	sort.Strings(out)
	return out
}

// defaultSchemaResolver loads real embedded multi-major provider schemas via
// terraformschema.Default() when ESHU_TERRAFORM_SCHEMA_DIR is unset, or loads
// operator-provided bundles via terraformschema.LoadFromDir when set. Any load
// error fails closed instead of silently falling back.
func defaultSchemaResolver() (ProviderSchemaResolver, error) {
	base := NewDriftAllowlistSchemaResolver().(*schemaResolver)
	schemaDir := strings.TrimSpace(os.Getenv(terraformschema.SchemaDirEnv))
	if schemaDir == "" {
		reg, err := terraformschema.Default()
		if err != nil {
			return nil, fmt.Errorf("load embedded terraform schemas: %w", err)
		}
		return &registrySchemaResolver{
			registry:         reg,
			allowlist:        base,
			operatorOverride: false,
		}, nil
	}
	reg, err := terraformschema.LoadFromDir(schemaDir)
	if err != nil {
		return nil, fmt.Errorf("load %s %q: %w", terraformschema.SchemaDirEnv, schemaDir, err)
	}
	return &registrySchemaResolver{
		registry:         reg,
		allowlist:        base,
		operatorOverride: true,
	}, nil
}
