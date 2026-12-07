// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"

	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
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
// inside it) as sensitive.
type SchemaSensitiveAttributeReporter interface {
	IsSensitiveAttribute(resourceType string, attributeKey string) bool
}

// SchemaAttributePathFilter restricts composite attribute emission to explicit
// allowlisted leaf dot-paths when a resource type is covered only by the drift
// allowlist rather than a full provider schema bundle.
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

func (r *schemaResolver) IsSensitiveAttribute(resourceType string, attributeKey string) bool {
	if r == nil {
		return false
	}
	attrs, ok := r.sensitiveAttributes[strings.TrimSpace(resourceType)]
	if !ok {
		return false
	}
	_, ok = attrs[strings.TrimSpace(attributeKey)]
	return ok
}

func (r *schemaResolver) HasResourceType(resourceType string) bool {
	if r == nil {
		return false
	}
	_, ok := r.stateAttributes[strings.TrimSpace(resourceType)]
	return ok
}

func (r *schemaResolver) HasAllowedPaths(resourceType string) bool {
	if r == nil {
		return false
	}
	_, ok := r.allowedLeafPaths[strings.TrimSpace(resourceType)]
	return ok
}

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

// defaultSchemaResolver loads an operator-provided ESHU_TERRAFORM_SCHEMA_DIR
// bundle when configured, failing closed on unreadable, empty, or corrupt
// schema directories instead of silently falling back to the built-in drift
// allowlist. When ESHU_TERRAFORM_SCHEMA_DIR is unset, it returns
// NewDriftAllowlistSchemaResolver.
func defaultSchemaResolver() (ProviderSchemaResolver, error) {
	base := NewDriftAllowlistSchemaResolver().(*schemaResolver)
	schemaDir := strings.TrimSpace(os.Getenv("ESHU_TERRAFORM_SCHEMA_DIR"))
	if schemaDir == "" {
		return base, nil
	}
	loaded, err := loadSchemaResolverFromDir(schemaDir)
	if err != nil {
		return nil, fmt.Errorf("load ESHU_TERRAFORM_SCHEMA_DIR %q: %w", schemaDir, err)
	}
	for resourceType, keys := range base.stateAttributes {
		set, ok := loaded.stateAttributes[resourceType]
		if !ok {
			set = map[string]struct{}{}
			loaded.stateAttributes[resourceType] = set
			copyPathSet(base.allowedLeafPaths, &loaded.allowedLeafPaths, resourceType)
			copyPathSet(base.allowedPathPrefixes, &loaded.allowedPathPrefixes, resourceType)
		}
		for k := range keys {
			if loaded.IsSensitiveAttribute(resourceType, k) {
				continue
			}
			// Never merge drift-allowlist composite prefix keys into a
			// resource type defined by ESHU_TERRAFORM_SCHEMA_DIR without
			// allowlist leaf path filtering.
			if ok {
				if _, inLoaded := set[k]; !inLoaded && base.IsAllowedPathPrefix(resourceType, k) {
					continue
				}
			}
			set[k] = struct{}{}
		}
	}
	return loaded, nil
}

func copyPathSet(src map[string]map[string]struct{}, dst *map[string]map[string]struct{}, resourceType string) {
	paths, ok := src[resourceType]
	if !ok {
		return
	}
	if *dst == nil {
		*dst = map[string]map[string]struct{}{}
	}
	copied := make(map[string]struct{}, len(paths))
	for p := range paths {
		copied[p] = struct{}{}
	}
	(*dst)[resourceType] = copied
}

type providerSchemaBundle struct {
	ProviderSchemas map[string]providerSchemaEntry `json:"provider_schemas"`
}

type providerSchemaEntry struct {
	ResourceSchemas   map[string]schemaVersionEntry `json:"resource_schemas"`
	DataSourceSchemas map[string]schemaVersionEntry `json:"data_source_schemas"`
}

type schemaVersionEntry struct {
	Block schemaBlock `json:"block"`
}

type schemaBlock struct {
	Attributes map[string]schemaAttributeSpec `json:"attributes"`
	BlockTypes map[string]schemaBlockTypeSpec `json:"block_types"`
}

type schemaAttributeSpec struct {
	Sensitive  bool              `json:"sensitive"`
	NestedType *schemaNestedType `json:"nested_type"`
}

type schemaNestedType struct {
	Attributes map[string]schemaAttributeSpec `json:"attributes"`
}

type schemaBlockTypeSpec struct {
	Block schemaBlock `json:"block"`
}

func loadSchemaResolverFromDir(dir string) (*schemaResolver, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open terraform schema dir %q: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	resolved := &schemaResolver{
		stateAttributes:     map[string]map[string]struct{}{},
		sensitiveAttributes: map[string]map[string]struct{}{},
	}
	bundleFiles := 0
	err = fs.WalkDir(root.FS(), ".", func(relPath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".json") && !strings.HasSuffix(entry.Name(), ".json.gz") {
			return nil
		}
		bundleFiles++
		return loadSchemaBundleFile(resolved, root, relPath)
	})
	if err != nil {
		return nil, err
	}
	if bundleFiles == 0 {
		return nil, fmt.Errorf("no terraform schema bundles (.json or .json.gz) found in %q", dir)
	}
	return resolved, nil
}

func loadSchemaBundleFile(dst *schemaResolver, root *os.Root, relPath string) error {
	file, err := root.Open(relPath)
	if err != nil {
		return fmt.Errorf("open terraform schema %q: %w", relPath, err)
	}
	defer func() { _ = file.Close() }()

	var reader io.Reader = file
	if strings.HasSuffix(relPath, ".gz") {
		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("open gzip terraform schema %q: %w", relPath, err)
		}
		defer func() { _ = gzReader.Close() }()
		reader = gzReader
	}

	var bundle providerSchemaBundle
	if err := json.NewDecoder(io.LimitReader(reader, maxStateBytes+1)).Decode(&bundle); err != nil {
		return fmt.Errorf("decode terraform schema %q: %w", relPath, err)
	}
	if bundle.ProviderSchemas == nil {
		return fmt.Errorf("decode terraform schema %q: missing provider_schemas", relPath)
	}
	for _, provider := range bundle.ProviderSchemas {
		mergeSchemaEntries(dst, provider.ResourceSchemas, "")
		mergeSchemaEntries(dst, provider.DataSourceSchemas, "data.")
	}
	return nil
}

func mergeSchemaEntries(dst *schemaResolver, entries map[string]schemaVersionEntry, keyPrefix string) {
	markSensitive := func(resourceType, attrKey string) {
		if dst.sensitiveAttributes == nil {
			dst.sensitiveAttributes = map[string]map[string]struct{}{}
		}
		sens, ok := dst.sensitiveAttributes[resourceType]
		if !ok {
			sens = map[string]struct{}{}
			dst.sensitiveAttributes[resourceType] = sens
		}
		sens[attrKey] = struct{}{}
		if set, ok := dst.stateAttributes[resourceType]; ok {
			delete(set, attrKey)
		}
	}

	for resourceType, schema := range entries {
		resourceType = strings.TrimSpace(resourceType)
		if resourceType == "" {
			continue
		}
		if keyPrefix != "" && !strings.HasPrefix(resourceType, keyPrefix) {
			resourceType = keyPrefix + resourceType
		}
		if isDeniedDriftResourceType(resourceType) {
			continue
		}
		set, ok := dst.stateAttributes[resourceType]
		if !ok {
			set = map[string]struct{}{}
			dst.stateAttributes[resourceType] = set
		}
		for attr, spec := range schema.Block.Attributes {
			if attributeHasSensitive(spec) {
				markSensitive(resourceType, attr)
				continue
			}
			if dst.IsSensitiveAttribute(resourceType, attr) {
				continue
			}
			set[attr] = struct{}{}
		}
		for block, spec := range schema.Block.BlockTypes {
			if blockHasSensitive(spec.Block) {
				markSensitive(resourceType, block)
				continue
			}
			if dst.IsSensitiveAttribute(resourceType, block) {
				continue
			}
			set[block] = struct{}{}
		}
	}
}

func attributeHasSensitive(spec schemaAttributeSpec) bool {
	if spec.Sensitive {
		return true
	}
	if spec.NestedType == nil {
		return false
	}
	for _, child := range spec.NestedType.Attributes {
		if attributeHasSensitive(child) {
			return true
		}
	}
	return false
}

func blockHasSensitive(block schemaBlock) bool {
	for _, attr := range block.Attributes {
		if attributeHasSensitive(attr) {
			return true
		}
	}
	for _, child := range block.BlockTypes {
		if blockHasSensitive(child.Block) {
			return true
		}
	}
	return false
}
