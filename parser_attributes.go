// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

type attributeValue struct {
	Key                   string
	Value                 any
	Scalar                bool
	TagMap                bool
	Tags                  []tagValue
	InvalidTagMap         bool
	TagMapDropReason      string
	TagMapSourceShape     string
	Preclassified         bool
	PreclassifiedDecision RedactionDecision
}

var errCompositeShapeMismatch = errors.New("terraform state composite shape mismatch")

func (p *stateParser) readAttributeValues(providerSource string, resourceType string) ([]attributeValue, error) {
	if err := readOpeningDelim(p.decoder, '{', "terraform state resource attributes"); err != nil {
		return nil, err
	}
	attributes := []attributeValue{}
	for p.decoder.More() {
		token, err := p.decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read terraform state resource attribute key: %w", err)
		}
		key, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("terraform state resource attribute key must be a string")
		}
		switch key {
		case "tags", "tags_all":
			tags, dropReason, sourceShape, err := readTagValues(p.decoder, key)
			if err != nil {
				return nil, err
			}
			attributes = append(attributes, attributeValue{
				Key:               key,
				TagMap:            true,
				Tags:              tags,
				InvalidTagMap:     dropReason != "",
				TagMapDropReason:  dropReason,
				TagMapSourceShape: sourceShape,
			})
		default:
			value, scalar, decision, preclassified, err := p.readAttributeBody(providerSource, resourceType, key)
			if err != nil {
				return nil, fmt.Errorf("decode terraform state resource attribute %q: %w", key, err)
			}
			attributes = append(attributes, attributeValue{
				Key:                   key,
				Value:                 value,
				Scalar:                scalar,
				Preclassified:         preclassified,
				PreclassifiedDecision: decision,
			})
		}
	}
	if _, err := p.decoder.Token(); err != nil {
		return nil, fmt.Errorf("close terraform state resource attributes: %w", err)
	}
	return attributes, nil
}

func (p *stateParser) readAttributeBody(providerSource string, resourceType string, key string) (any, bool, RedactionDecision, bool, error) {
	token, err := p.decoder.Token()
	if err != nil {
		return nil, false, RedactionDecision{}, false, err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return token, true, RedactionDecision{}, false, nil
	}
	if delim != '{' && delim != '[' {
		return nil, false, RedactionDecision{}, false, fmt.Errorf("unsupported json delimiter %q at terraform state attribute %q", delim, key)
	}
	decision := p.compositeCaptureDecision(providerSource, resourceType, key)
	if decision.Action != ActionPreserve {
		return nil, false, decision, true, skipNested(p.decoder, delim)
	}
	value, err := p.readCompositeValue(delim, resourceType, key)
	if err != nil {
		if errors.Is(err, errCompositeShapeMismatch) {
			walkerDecision := RedactionDecision{
				Action: ActionDrop,
				Reason: CompositeCaptureSkipReasonWalkerError,
				Source: compositeAttributeSource(key),
			}
			return nil, false, walkerDecision, true, nil
		}
		return nil, false, RedactionDecision{}, false, err
	}
	return value, false, RedactionDecision{}, false, nil
}

func (p *stateParser) compositeCaptureDecision(providerSource string, resourceType string, key string) RedactionDecision {
	if !p.isAllowlistedCompositePrefix(resourceType, key) &&
		(p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, key) || sdk.IsSensitiveKeyName(key)) {
		return RedactionDecision{
			Action:         ActionDrop,
			Reason:         ReasonKnownSensitiveKey,
			Source:         compositeAttributeSource(key),
			RuleSetVersion: p.options.RedactionRules.Version(),
		}
	}
	trust := p.schemaTrustForProvider(providerSource, resourceType, key)
	if trust == SchemaKnown {
		if filter, ok := p.options.SchemaResolver.(SchemaAttributePathFilter); ok && filter.HasAllowedPaths(resourceType) {
			if !filter.IsAllowedLeafPath(resourceType, key) && !filter.IsAllowedPathPrefix(resourceType, key) {
				trust = SchemaUnknown
			}
		}
	}
	return p.options.RedactionRules.Classify(
		compositeAttributeSource(key),
		trust,
		FieldComposite,
	)
}

func compositeAttributeSource(key string) string {
	return "resources.*.attributes." + key
}

func compositeSkipCause(decision RedactionDecision) string {
	switch decision.Reason {
	case ReasonUnknownProviderSchema:
		return CompositeCaptureSkipReasonSchemaUnknown
	case ReasonKnownSensitiveKey:
		return CompositeCaptureSkipReasonSensitiveSource
	case ReasonUnknownRuleSet:
		return CompositeCaptureSkipReasonUnknownRuleSet
	case ReasonUnknownFieldKind:
		return CompositeCaptureSkipReasonUnknownFieldKind
	default:
		return decision.Reason
	}
}

func (p *stateParser) classifyAttributes(
	providerSource string,
	resourceType string,
	address string,
	input []attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) (map[string]any, []sdk.Redaction, error) {
	attributes := make(map[string]any, len(input))
	var factRedactions []sdk.Redaction
	for _, attribute := range input {
		if attribute.TagMap {
			continue
		}
		if err := p.classifyAttribute(attributes, &factRedactions, providerSource, resourceType, address, attribute, sensitiveAttrs); err != nil {
			return nil, nil, err
		}
	}
	if len(attributes) == 0 {
		return nil, factRedactions, nil
	}
	return attributes, factRedactions, nil
}

func (p *stateParser) classifyAttribute(
	attributes map[string]any,
	factRedactions *[]sdk.Redaction,
	providerSource string,
	resourceType string,
	address string,
	attribute attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) error {
	source := "resources." + address + ".attributes." + attribute.Key
	kind := FieldComposite
	if attribute.Scalar {
		kind = FieldScalar
	}

	var decision RedactionDecision
	switch {
	case sensitiveAttrs.IsSensitive(attribute.Key):
		decision = RedactionDecision{
			Action:         ActionDrop,
			Reason:         ReasonKnownSensitiveKey,
			Source:         source,
			RuleSetVersion: p.options.RedactionRules.Version(),
		}
	case attribute.Preclassified:
		decision = attribute.PreclassifiedDecision
	case !p.isAllowlistedCompositePrefix(resourceType, attribute.Key) && p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, attribute.Key):
		decision = RedactionDecision{
			Action:         ActionDrop,
			Reason:         ReasonKnownSensitiveKey,
			Source:         source,
			RuleSetVersion: p.options.RedactionRules.Version(),
		}
	case sdk.IsSensitiveKeyName(attribute.Key):
		action := ActionRedact
		if !attribute.Scalar {
			action = ActionDrop
		}
		decision = RedactionDecision{
			Action:         action,
			Reason:         ReasonKnownSensitiveKey,
			Source:         source,
			RuleSetVersion: p.options.RedactionRules.Version(),
		}
	default:
		decision = p.options.RedactionRules.Classify(
			source,
			p.classificationSchemaTrustForProvider(providerSource, resourceType, attribute.Key, attribute.Scalar, attribute.Value != nil),
			kind,
		)
	}

	switch decision.Action {
	case ActionPreserve:
		if attribute.Scalar || attribute.Value == nil {
			attributes[attribute.Key] = attribute.Value
		} else if filter, ok := p.options.SchemaResolver.(SchemaAttributePathFilter); ok && filter.HasAllowedPaths(resourceType) {
			if pruned, keep := p.pruneAllowlistedComposite(
				filter,
				providerSource,
				resourceType,
				attribute.Value,
				attribute.Key,
				source,
				"attributes."+attribute.Key,
				sensitiveAttrs,
				factRedactions,
			); keep {
				attributes[attribute.Key] = pruned
			}
		} else {
			attributes[attribute.Key] = p.applyLeafClassification(
				providerSource,
				resourceType,
				attribute.Value,
				attribute.Key,
				source,
				"attributes."+attribute.Key,
				sensitiveAttrs,
				factRedactions,
			)
		}
	case ActionRedact:
		p.recordRedaction(decision.Reason)
		*factRedactions = append(*factRedactions, sdk.Redaction{
			Field:  "attributes." + attribute.Key,
			Reason: decision.Reason,
		})
		// SDK payload validation rejects sensitive-looking map keys regardless of value.
		if !sdk.IsSensitiveKeyName(attribute.Key) {
			attributes[attribute.Key] = redactionMap(RedactScalar(attribute.Value, decision.Reason, decision.Source, p.options.RedactionKey))
		}
	case ActionDrop:
		p.recordRedaction(decision.Reason)
		*factRedactions = append(*factRedactions, sdk.Redaction{
			Field:  "attributes." + attribute.Key,
			Reason: decision.Reason,
		})
		if attribute.Preclassified && !attribute.Scalar {
			p.recordCompositeAttributeWarning(resourceType, attribute.Key, compositeSkipCause(decision))
			return nil
		}
		if err := p.emitWarning(warningPayload{
			WarningKind: "attribute_dropped",
			Reason:      decision.Reason,
			Source:      decision.Source,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (p *stateParser) applyLeafClassification(
	providerSource string,
	resourceType string,
	value any,
	dotPath string,
	sourcePath string,
	attrPath string,
	sensitiveAttrs sensitiveAttributeSet,
	factRedactions *[]sdk.Redaction,
) any {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := typed[key]
			childDotPath := dotPath + "." + key
			childAttrPath := attrPath + "." + key
			if sdk.IsSensitiveKeyName(key) || sensitiveAttrs.IsSensitive(childDotPath) || p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, childDotPath) {
				p.recordRedaction(ReasonKnownSensitiveKey)
				*factRedactions = append(*factRedactions, sdk.Redaction{
					Field:  childAttrPath,
					Reason: ReasonKnownSensitiveKey,
				})
				delete(typed, key)
				continue
			}
			typed[key] = p.applyLeafClassification(providerSource, resourceType, child, childDotPath, sourcePath+"."+key, childAttrPath, sensitiveAttrs, factRedactions)
		}
		return typed
	case []any:
		for index, child := range typed {
			typed[index] = p.applyLeafClassification(providerSource, resourceType, child, dotPath, sourcePath, attrPath, sensitiveAttrs, factRedactions)
		}
		return typed
	case nil:
		return nil
	default:
		classified, _ := p.classifyLeafScalar(typed, sourcePath, attrPath, factRedactions)
		return classified
	}
}

func (p *stateParser) isAllowlistedCompositePrefix(resourceType string, key string) bool {
	if isHardSensitiveStateAttribute(resourceType, key) || sdk.IsSensitiveKeyName(key) || isWriteOnlyPath(key) {
		return false
	}
	filter, ok := p.options.SchemaResolver.(SchemaAttributePathFilter)
	return ok && filter.HasAllowedPaths(resourceType) && filter.IsAllowedPathPrefix(resourceType, key)
}

func (p *stateParser) isAlwaysSensitiveStateAttributeForProvider(providerSource string, resourceType string, attributeKey string) bool {
	if isHardSensitiveStateAttribute(resourceType, attributeKey) || isWriteOnlyPath(attributeKey) {
		return true
	}
	if pa, ok := p.options.SchemaResolver.(ProviderAwareSchemaResolver); ok {
		return pa.IsSensitiveAttributeForProvider(providerSource, 0, resourceType, attributeKey)
	}
	if reporter, ok := p.options.SchemaResolver.(SchemaSensitiveAttributeReporter); ok {
		return reporter.IsSensitiveAttribute(resourceType, attributeKey)
	}
	return false
}

func (p *stateParser) schemaTrustForProvider(providerSource string, resourceType string, attributeKey string) SchemaTrust {
	if p.options.SchemaResolver == nil || resourceType == "" || attributeKey == "" {
		return SchemaUnknown
	}
	if p.isAllowlistedCompositePrefix(resourceType, attributeKey) {
		return SchemaKnown
	}
	if p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, attributeKey) {
		return SchemaUnknown
	}
	if pa, ok := p.options.SchemaResolver.(ProviderAwareSchemaResolver); ok {
		if pa.HasAttributeForProvider(providerSource, 0, resourceType, attributeKey) {
			return SchemaKnown
		}
		return SchemaUnknown
	}
	if p.options.SchemaResolver.HasAttribute(resourceType, attributeKey) {
		return SchemaKnown
	}
	return SchemaUnknown
}
