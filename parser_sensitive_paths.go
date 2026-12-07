// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// sensitiveAttributeSet tracks dot-paths explicitly marked sensitive by a
// Terraform state v4 instance's sensitive_attributes array.
type sensitiveAttributeSet struct {
	allSensitive bool
	paths        map[string]struct{}
}

func (s *sensitiveAttributeSet) addPath(dotPath string) {
	dotPath = strings.TrimSpace(dotPath)
	if dotPath == "" {
		s.allSensitive = true
		return
	}
	if s.paths == nil {
		s.paths = map[string]struct{}{}
	}
	s.paths[dotPath] = struct{}{}
}

// IsSensitive reports whether dotPath or any of its ancestor paths is marked
// sensitive in the Terraform state instance.
func (s sensitiveAttributeSet) IsSensitive(dotPath string) bool {
	if s.allSensitive {
		return true
	}
	if len(s.paths) == 0 {
		return false
	}
	dotPath = strings.TrimSpace(dotPath)
	if dotPath == "" {
		return false
	}
	for rest := dotPath; ; {
		if _, ok := s.paths[rest]; ok {
			return true
		}
		idx := strings.LastIndexByte(rest, '.')
		if idx < 0 {
			break
		}
		rest = rest[:idx]
	}
	return false
}

// readSensitiveAttributes decodes a Terraform state v4 instance
// sensitive_attributes value. Standard entries are arrays of step objects
// [{"type":"get_attr","value":"..."}, {"type":"index",...}]; an empty path
// entry [] or malformed non-null shape fails closed (allSensitive = true).
func readSensitiveAttributes(decoder *json.Decoder) (sensitiveAttributeSet, error) {
	token, err := decoder.Token()
	if err != nil {
		return sensitiveAttributeSet{}, fmt.Errorf("read terraform state sensitive_attributes: %w", err)
	}
	if token == nil {
		return sensitiveAttributeSet{}, nil
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return sensitiveAttributeSet{allSensitive: true}, nil
	}
	if delim != '[' {
		if err := skipNested(decoder, delim); err != nil {
			return sensitiveAttributeSet{}, fmt.Errorf("skip malformed terraform state sensitive_attributes: %w", err)
		}
		return sensitiveAttributeSet{allSensitive: true}, nil
	}

	var result sensitiveAttributeSet
	for decoder.More() {
		entryToken, err := decoder.Token()
		if err != nil {
			return sensitiveAttributeSet{}, fmt.Errorf("read terraform state sensitive_attributes entry: %w", err)
		}
		switch typed := entryToken.(type) {
		case string:
			result.addPath(typed)
		case json.Delim:
			if typed != '[' {
				if err := skipNested(decoder, typed); err != nil {
					return sensitiveAttributeSet{}, fmt.Errorf("skip malformed terraform state sensitive_attributes entry: %w", err)
				}
				result.allSensitive = true
				continue
			}
			path, all, err := readSensitiveAttributePath(decoder)
			if err != nil {
				return sensitiveAttributeSet{}, err
			}
			if all {
				result.allSensitive = true
			} else {
				result.addPath(path)
			}
		default:
			result.allSensitive = true
		}
	}
	if _, err := decoder.Token(); err != nil {
		return sensitiveAttributeSet{}, fmt.Errorf("close terraform state sensitive_attributes: %w", err)
	}
	return result, nil
}

func readSensitiveAttributePath(decoder *json.Decoder) (string, bool, error) {
	var segments []string
	sawStep := false
	truncated := false

	for decoder.More() {
		sawStep = true
		stepToken, err := decoder.Token()
		if err != nil {
			return "", false, fmt.Errorf("read terraform state sensitive_attributes step: %w", err)
		}
		delim, isDelim := stepToken.(json.Delim)
		if !isDelim || delim != '{' {
			if isDelim {
				if err := skipNested(decoder, delim); err != nil {
					return "", false, fmt.Errorf("skip malformed terraform state sensitive_attributes step: %w", err)
				}
			}
			truncated = true
			continue
		}
		stepType, stepAttr, err := readSensitivePathStep(decoder)
		if err != nil {
			return "", false, err
		}
		switch stepType {
		case "get_attr":
			if stepAttr == "" {
				truncated = true
			} else if !truncated {
				segments = append(segments, stepAttr)
			}
		case "index":
			// Array/map index steps apply conservatively across all elements at this path.
		default:
			truncated = true
		}
	}
	if _, err := decoder.Token(); err != nil {
		return "", false, fmt.Errorf("close terraform state sensitive_attributes path: %w", err)
	}
	if !sawStep || len(segments) == 0 {
		return "", true, nil
	}
	return strings.Join(segments, "."), false, nil
}

func readSensitivePathStep(decoder *json.Decoder) (stepType string, attrName string, err error) {
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return "", "", fmt.Errorf("read terraform state sensitive_attributes step key: %w", err)
		}
		key, isStr := keyToken.(string)
		if !isStr {
			return "", "", fmt.Errorf("terraform state sensitive_attributes step key must be a string")
		}
		switch key {
		case "type":
			val, err := readString(decoder, "terraform state sensitive_attributes step type")
			if err != nil {
				return "", "", err
			}
			stepType = strings.TrimSpace(val)
		case "value":
			val, scalar, err := readScalarOrSkip(decoder)
			if err != nil {
				return "", "", err
			}
			if scalar {
				if s, isString := val.(string); isString {
					attrName = strings.TrimSpace(s)
				}
			}
		default:
			if err := skipValue(decoder); err != nil {
				return "", "", err
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return "", "", fmt.Errorf("close terraform state sensitive_attributes step: %w", err)
	}
	return stepType, attrName, nil
}

// pruneAllowlistedComposite filters a walked composite attribute down to only
// the explicit leaf dot-paths permitted by SchemaAttributePathFilter while
// recording redactions for any sensitive fields inside dropped or kept subtrees.
func (p *stateParser) pruneAllowlistedComposite(
	filter SchemaAttributePathFilter,
	resourceType string,
	value any,
	dotPath string,
	sourcePath string,
	attrPath string,
	sensitiveAttrs sensitiveAttributeSet,
	factRedactions *[]sdk.Redaction,
) (any, bool) {
	if sensitiveAttrs.IsSensitive(dotPath) {
		p.recordRedaction(ReasonKnownSensitiveKey)
		*factRedactions = append(*factRedactions, sdk.Redaction{
			Field:  attrPath,
			Reason: ReasonKnownSensitiveKey,
		})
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
					p.recordRedaction(ReasonKnownSensitiveKey)
					*factRedactions = append(*factRedactions, sdk.Redaction{
						Field:  childAttrPath,
						Reason: ReasonKnownSensitiveKey,
					})
				} else {
					p.recordSensitiveInDroppedSubtree(child, childDotPath, childSourcePath, childAttrPath, sensitiveAttrs, factRedactions)
				}
				continue
			}
			if sdk.IsSensitiveKeyName(key) || sensitiveAttrs.IsSensitive(childDotPath) {
				p.recordRedaction(ReasonKnownSensitiveKey)
				*factRedactions = append(*factRedactions, sdk.Redaction{
					Field:  childAttrPath,
					Reason: ReasonKnownSensitiveKey,
				})
				continue
			}
			pruned, keep := p.pruneAllowlistedComposite(
				filter, resourceType, child, childDotPath, childSourcePath, childAttrPath, sensitiveAttrs, factRedactions,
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
					filter, resourceType, elem, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions,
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
		p.recordRedaction(decision.Reason)
		*factRedactions = append(*factRedactions, sdk.Redaction{
			Field:  attrPath,
			Reason: decision.Reason,
		})
		return redactionMap(RedactScalar(value, decision.Reason, decision.Source, p.options.RedactionKey)), true
	case ActionDrop:
		p.recordRedaction(decision.Reason)
		*factRedactions = append(*factRedactions, sdk.Redaction{
			Field:  attrPath,
			Reason: decision.Reason,
		})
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
		p.recordRedaction(ReasonKnownSensitiveKey)
		*factRedactions = append(*factRedactions, sdk.Redaction{
			Field:  attrPath,
			Reason: ReasonKnownSensitiveKey,
		})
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
				p.recordRedaction(ReasonKnownSensitiveKey)
				*factRedactions = append(*factRedactions, sdk.Redaction{
					Field:  childAttrPath,
					Reason: ReasonKnownSensitiveKey,
				})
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
