// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
)

func (p *stateParser) readCompositeValue(opening json.Delim, resourceType string, attributeKey string) (any, error) {
	value, walkErr := p.walkComposite(opening, attributeKey)
	if walkErr == nil {
		return value, nil
	}
	_ = drainBalancedScope(p.decoder)
	return nil, errCompositeShapeMismatch
}

func (p *stateParser) walkComposite(opening json.Delim, path string) (any, error) {
	switch opening {
	case '{':
		return p.walkObject(path)
	case '[':
		return p.walkArray(path)
	default:
		return nil, fmt.Errorf("unsupported json delimiter %q for composite at %q", opening, path)
	}
}

func (p *stateParser) walkObject(path string) (map[string]any, error) {
	out := map[string]any{}
	for p.decoder.More() {
		token, err := p.decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("walk %q object key: %w", path, err)
		}
		key, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("walk %q expected object key, got %T", path, token)
		}
		child, err := p.walkValue(path + "." + key)
		if err != nil {
			return nil, err
		}
		out[key] = child
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, fmt.Errorf("walk %q close object: %w", path, err)
	}
	return out, nil
}

func (p *stateParser) walkArray(path string) ([]any, error) {
	out := []any{}
	for p.decoder.More() {
		child, err := p.walkValue(path)
		if err != nil {
			return nil, err
		}
		out = append(out, child)
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, fmt.Errorf("walk %q close array: %w", path, err)
	}
	return out, nil
}

func (p *stateParser) walkValue(path string) (any, error) {
	token, err := p.decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("walk %q value: %w", path, err)
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, nil
	}
	return p.walkComposite(delim, path)
}

func drainBalancedScope(decoder *json.Decoder) error {
	depth := 1
	for depth > 0 {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		nested, isDelim := token.(json.Delim)
		if !isDelim {
			continue
		}
		switch nested {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
	}
	return nil
}
