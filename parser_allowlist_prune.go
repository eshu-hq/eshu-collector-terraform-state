// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"sort"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func (p *stateParser) appendFactRedaction(factRedactions *[]sdk.Redaction, field string, reason string) {
	p.recordRedaction(reason)
	*factRedactions = append(*factRedactions, sdk.Redaction{Field: field, Reason: reason})
}

// pruneAllowlistedComposite filters a walked composite attribute down to only
// the explicit leaf dot-paths permitted by SchemaAttributePathFilter while
// recording redactions for any sensitive fields inside dropped or kept subtrees.
func (p *stateParser) pruneAllowlistedComposite(
	filter SchemaAttributePathFilter,
	providerSource string,
	resourceType string,
	value any,
	dotPath string,
	sourcePath string,
	attrPath string,
	sensitiveAttrs sensitiveAttributeSet,
	factRedactions *[]sdk.Redaction,
) (any, bool) {
	if sensitiveAttrs.IsSensitive(dotPath) {
		p.appendFactRedaction(factRedactions, attrPath, ReasonKnownSensitiveKey)
		return nil, false
	}

	switch typed := value.(type) {
	case map[string]any:
		if !filter.IsAllowedPathPrefix(resourceType, dotPath) {
			p.recordSensitiveInDroppedSubtree(typed, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions)
			return nil, false
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := make(map[string]any)
		for _, key := range keys {
			child := typed[key]
			childDotPath := dotPath + "." + key
			childSourcePath := sourcePath + "." + key
			childAttrPath := attrPath + "." + key
			isLeaf := filter.IsAllowedLeafPath(resourceType, childDotPath)
			isPrefix := filter.IsAllowedPathPrefix(resourceType, childDotPath)
			if !isLeaf && !isPrefix {
				if sdk.IsSensitiveKeyName(key) || sensitiveAttrs.IsSensitive(childDotPath) || p.options.RedactionRules.isSensitiveSource(childSourcePath) {
					p.appendFactRedaction(factRedactions, childAttrPath, ReasonKnownSensitiveKey)
				} else {
					p.recordSensitiveInDroppedSubtree(child, childDotPath, childSourcePath, childAttrPath, sensitiveAttrs, factRedactions)
				}
				continue
			}
			if sdk.IsSensitiveKeyName(key) || sensitiveAttrs.IsSensitive(childDotPath) || (isLeaf && p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, childDotPath)) {
				p.appendFactRedaction(factRedactions, childAttrPath, ReasonKnownSensitiveKey)
				continue
			}
			pruned, keep := p.pruneAllowlistedComposite(
				filter, providerSource, resourceType, child, childDotPath, childSourcePath, childAttrPath, sensitiveAttrs, factRedactions,
			)
			if keep {
				out[key] = pruned
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true

	case []any:
		if filter.IsAllowedLeafPath(resourceType, dotPath) {
			if len(typed) == 0 {
				return []any{}, true
			}
			out := make([]any, 0, len(typed))
			for _, elem := range typed {
				switch elem.(type) {
				case map[string]any, []any:
					p.recordSensitiveInDroppedSubtree(elem, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions)
				case nil:
					out = append(out, nil)
				default:
					classified, keep := p.classifyLeafScalar(elem, sourcePath, attrPath, factRedactions)
					if keep {
						out = append(out, classified)
					}
				}
			}
			return out, true
		}
		if filter.IsAllowedPathPrefix(resourceType, dotPath) {
			out := make([]any, 0, len(typed))
			for _, elem := range typed {
				pruned, keep := p.pruneAllowlistedComposite(
					filter, providerSource, resourceType, elem, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions,
				)
				if keep {
					out = append(out, pruned)
				}
			}
			if len(out) == 0 {
				return nil, false
			}
			return out, true
		}
		p.recordSensitiveInDroppedSubtree(typed, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions)
		return nil, false

	case nil:
		if filter.IsAllowedLeafPath(resourceType, dotPath) {
			return nil, true
		}
		return nil, false

	default:
		if !filter.IsAllowedLeafPath(resourceType, dotPath) {
			return nil, false
		}
		return p.classifyLeafScalar(typed, sourcePath, attrPath, factRedactions)
	}
}

func (p *stateParser) classifyLeafScalar(
	value any,
	sourcePath string,
	attrPath string,
	factRedactions *[]sdk.Redaction,
) (any, bool) {
	decision := p.options.RedactionRules.Classify(sourcePath, SchemaKnown, FieldScalar)
	switch decision.Action {
	case ActionRedact:
		p.appendFactRedaction(factRedactions, attrPath, decision.Reason)
		return redactionMap(RedactScalar(value, decision.Reason, decision.Source, p.options.RedactionKey)), true
	case ActionDrop:
		p.appendFactRedaction(factRedactions, attrPath, decision.Reason)
		return nil, false
	default:
		return value, true
	}
}

func (p *stateParser) recordSensitiveInDroppedSubtree(
	value any,
	dotPath string,
	sourcePath string,
	attrPath string,
	sensitiveAttrs sensitiveAttributeSet,
	factRedactions *[]sdk.Redaction,
) {
	if sensitiveAttrs.IsSensitive(dotPath) {
		p.appendFactRedaction(factRedactions, attrPath, ReasonKnownSensitiveKey)
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			childDotPath := dotPath + "." + key
			childSourcePath := sourcePath + "." + key
			childAttrPath := attrPath + "." + key
			if sdk.IsSensitiveKeyName(key) || sensitiveAttrs.IsSensitive(childDotPath) || p.options.RedactionRules.isSensitiveSource(childSourcePath) {
				p.appendFactRedaction(factRedactions, childAttrPath, ReasonKnownSensitiveKey)
				continue
			}
			p.recordSensitiveInDroppedSubtree(typed[key], childDotPath, childSourcePath, childAttrPath, sensitiveAttrs, factRedactions)
		}
	case []any:
		for _, elem := range typed {
			p.recordSensitiveInDroppedSubtree(elem, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions)
		}
	}
}
