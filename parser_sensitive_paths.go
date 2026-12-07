// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"strings"
)

// sensitiveAttributeSet tracks dot-paths explicitly marked sensitive by a
// Terraform state v4 instance's sensitive_attributes array.
type sensitiveAttributeSet struct {
	allSensitive bool
	paths        map[string]struct{}
	directPaths  map[string]struct{}
	memberPaths  map[string]map[string]struct{}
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
	if s.directPaths == nil {
		s.directPaths = map[string]struct{}{}
	}
	s.directPaths[dotPath] = struct{}{}
}

func (s *sensitiveAttributeSet) addMapMemberPath(parent string, member string) {
	parent = strings.TrimSpace(parent)
	if parent == "" {
		s.allSensitive = true
		return
	}
	if s.paths == nil {
		s.paths = map[string]struct{}{}
	}
	// Keep parent in paths so general attribute classification stays fail-closed
	// on map(object(...)) and set(string) attributes.
	s.paths[parent] = struct{}{}
	if s.memberPaths == nil {
		s.memberPaths = map[string]map[string]struct{}{}
	}
	members, ok := s.memberPaths[parent]
	if !ok {
		members = map[string]struct{}{}
		s.memberPaths[parent] = members
	}
	members[member] = struct{}{}
}

// IsSensitive reports whether dotPath or any of its ancestor paths is marked
// sensitive in the Terraform state instance.
func (s sensitiveAttributeSet) IsSensitive(dotPath string) bool {
	if s.allSensitive {
		return true
	}
	return pathMatchesSet(s.paths, dotPath)
}

// IsDirectOrRootSensitive reports whether the whole instance is sensitive or
// key (or an ancestor) was directly marked whole-sensitive rather than only via
// a string-keyed map-member index.
func (s sensitiveAttributeSet) IsDirectOrRootSensitive(key string) bool {
	if s.allSensitive {
		return true
	}
	return pathMatchesSet(s.directPaths, key)
}

// IsMapMemberSensitive reports whether member inside parent is marked sensitive
// via whole-instance sensitivity, whole-parent sensitivity, a string-keyed map
// member index, or an explicit direct dot-path.
func (s sensitiveAttributeSet) IsMapMemberSensitive(parent string, member string) bool {
	if s.IsDirectOrRootSensitive(parent) {
		return true
	}
	parent = strings.TrimSpace(parent)
	if parent == "" {
		return false
	}
	if members, ok := s.memberPaths[parent]; ok {
		if _, found := members[member]; found {
			return true
		}
	}
	return pathMatchesSet(s.directPaths, parent+"."+member)
}

func pathMatchesSet(set map[string]struct{}, dotPath string) bool {
	if len(set) == 0 {
		return false
	}
	dotPath = strings.TrimSpace(dotPath)
	if dotPath == "" {
		return false
	}
	for rest := dotPath; ; {
		if _, ok := set[rest]; ok {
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
			parsed, err := readSensitiveAttributePath(decoder)
			if err != nil {
				return sensitiveAttributeSet{}, err
			}
			switch {
			case parsed.allSensitive:
				result.allSensitive = true
			case parsed.hasMember:
				result.addMapMemberPath(parsed.memberParent, parsed.memberKey)
			default:
				result.addPath(parsed.dotPath)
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

type sensitiveParsedPath struct {
	allSensitive bool
	dotPath      string
	memberParent string
	memberKey    string
	hasMember    bool
}

func readSensitiveAttributePath(decoder *json.Decoder) (sensitiveParsedPath, error) {
	var segments []string
	stepCount := 0
	truncated := false
	hasMember := false
	memberParent := ""
	memberKey := ""

	for decoder.More() {
		stepIdx := stepCount
		stepCount++
		stepToken, err := decoder.Token()
		if err != nil {
			return sensitiveParsedPath{}, fmt.Errorf("read terraform state sensitive_attributes step: %w", err)
		}
		delim, isDelim := stepToken.(json.Delim)
		if !isDelim || delim != '{' {
			if isDelim {
				if err := skipNested(decoder, delim); err != nil {
					return sensitiveParsedPath{}, fmt.Errorf("skip malformed terraform state sensitive_attributes step: %w", err)
				}
			}
			truncated = true
			continue
		}
		step, err := readSensitivePathStep(decoder)
		if err != nil {
			return sensitiveParsedPath{}, err
		}
		switch step.stepType {
		case "get_attr":
			if step.attrName == "" {
				truncated = true
			} else if !truncated {
				segments = append(segments, step.attrName)
			}
		case "index":
			// Only numeric (list/tuple) and composite (set-of-composites) index
			// steps align with JSON arrays whose elements share dotPath; map,
			// set(string), bool, and malformed index shapes truncate fail-closed.
			// When step 1 is a valid string-keyed index on a top-level attribute,
			// record the exact map member for per-tag granularity.
			if !step.indexSkippable {
				if !truncated && stepIdx == 1 && len(segments) == 1 && step.hasStringIndexKey {
					hasMember = true
					memberParent = segments[0]
					memberKey = step.stringIndexKey
				}
				truncated = true
			}
		default:
			truncated = true
		}
	}
	if _, err := decoder.Token(); err != nil {
		return sensitiveParsedPath{}, fmt.Errorf("close terraform state sensitive_attributes path: %w", err)
	}
	if stepCount == 0 || len(segments) == 0 {
		return sensitiveParsedPath{allSensitive: true}, nil
	}
	return sensitiveParsedPath{
		dotPath:      strings.Join(segments, "."),
		memberParent: memberParent,
		memberKey:    memberKey,
		hasMember:    hasMember,
	}, nil
}

type sensitivePathStep struct {
	stepType          string
	attrName          string
	indexSkippable    bool
	hasStringIndexKey bool
	stringIndexKey    string
}

type sensitiveIndexInfo struct {
	skippable    bool
	isStringType bool
	hasStringVal bool
	stringVal    string
}

func readSensitivePathStep(decoder *json.Decoder) (sensitivePathStep, error) {
	var step sensitivePathStep
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return sensitivePathStep{}, fmt.Errorf("read terraform state sensitive_attributes step key: %w", err)
		}
		key, isStr := keyToken.(string)
		if !isStr {
			return sensitivePathStep{}, fmt.Errorf("terraform state sensitive_attributes step key must be a string")
		}
		switch key {
		case "type":
			val, err := readString(decoder, "terraform state sensitive_attributes step type")
			if err != nil {
				return sensitivePathStep{}, err
			}
			step.stepType = strings.TrimSpace(val)
		case "value":
			if err := readSensitiveStepValue(decoder, &step); err != nil {
				return sensitivePathStep{}, err
			}
		default:
			if err := skipValue(decoder); err != nil {
				return sensitivePathStep{}, err
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return sensitivePathStep{}, fmt.Errorf("close terraform state sensitive_attributes step: %w", err)
	}
	return step, nil
}

func readSensitiveStepValue(decoder *json.Decoder, step *sensitivePathStep) error {
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read terraform state sensitive_attributes step value: %w", err)
	}
	switch typed := token.(type) {
	case string:
		step.attrName = strings.TrimSpace(typed)
		step.indexSkippable = false
		return nil
	case json.Delim:
		if typed == '{' {
			info, err := readSensitiveIndexValue(decoder)
			if err != nil {
				return err
			}
			step.indexSkippable = info.skippable
			if info.isStringType && info.hasStringVal {
				step.hasStringIndexKey = true
				step.stringIndexKey = info.stringVal
			}
			return nil
		}
		step.indexSkippable = false
		return skipNested(decoder, typed)
	default:
		step.indexSkippable = false
		return nil
	}
}

func readSensitiveIndexValue(decoder *json.Decoder) (sensitiveIndexInfo, error) {
	var info sensitiveIndexInfo
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return sensitiveIndexInfo{}, fmt.Errorf("read terraform state sensitive_attributes index key: %w", err)
		}
		key, isStr := keyToken.(string)
		if !isStr {
			return sensitiveIndexInfo{}, fmt.Errorf("terraform state sensitive_attributes index key must be a string")
		}
		switch key {
		case "type":
			if err := readSensitiveIndexType(decoder, &info); err != nil {
				return sensitiveIndexInfo{}, err
			}
		case "value":
			if err := readSensitiveIndexRawValue(decoder, &info); err != nil {
				return sensitiveIndexInfo{}, err
			}
		default:
			if err := skipValue(decoder); err != nil {
				return sensitiveIndexInfo{}, err
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return sensitiveIndexInfo{}, fmt.Errorf("close terraform state sensitive_attributes index value: %w", err)
	}
	return info, nil
}

func readSensitiveIndexType(decoder *json.Decoder, info *sensitiveIndexInfo) error {
	typeToken, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read terraform state sensitive_attributes index type: %w", err)
	}
	switch typed := typeToken.(type) {
	case string:
		switch strings.TrimSpace(typed) {
		case "number":
			info.skippable = true
			info.isStringType = false
		case "string":
			info.skippable = false
			info.isStringType = true
		default:
			info.skippable = false
			info.isStringType = false
		}
	case json.Delim:
		info.isStringType = false
		if typed == '[' {
			composite, err := readCompositeCTYTypeArray(decoder)
			if err != nil {
				return err
			}
			info.skippable = composite
		} else {
			if err := skipNested(decoder, typed); err != nil {
				return err
			}
			info.skippable = false
		}
	default:
		info.skippable = false
		info.isStringType = false
	}
	return nil
}

func readSensitiveIndexRawValue(decoder *json.Decoder, info *sensitiveIndexInfo) error {
	valToken, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read terraform state sensitive_attributes index value: %w", err)
	}
	switch typed := valToken.(type) {
	case string:
		info.hasStringVal = true
		info.stringVal = typed
	case json.Delim:
		info.hasStringVal = false
		return skipNested(decoder, typed)
	default:
		info.hasStringVal = false
	}
	return nil
}

func readCompositeCTYTypeArray(decoder *json.Decoder) (bool, error) {
	valid := false
	if decoder.More() {
		first, err := decoder.Token()
		if err != nil {
			return false, fmt.Errorf("read terraform state sensitive_attributes index type: %w", err)
		}
		if delim, isDelim := first.(json.Delim); isDelim {
			if err := skipNested(decoder, delim); err != nil {
				return false, err
			}
		} else if kind, ok := first.(string); ok {
			switch strings.TrimSpace(kind) {
			case "object", "list", "tuple", "set", "map":
				valid = true
			}
		}
		for decoder.More() {
			if err := skipValue(decoder); err != nil {
				return false, err
			}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return false, fmt.Errorf("close terraform state sensitive_attributes index type: %w", err)
	}
	return valid, nil
}
