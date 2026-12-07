// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"sort"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/identity"
	tfstatev1 "github.com/eshu-hq/eshu-sdk/factschema/terraformstate/v1"
)

const (
	nonScalarTagValueReason      = "non_scalar_tag_value"
	nullTagMapReason             = "null_tag_map"
	malformedTagMapReason        = "malformed_tag_map"
	unsupportedTagMapShapeReason = "unsupported_tag_map_shape"
)

type tagValue struct {
	Key    string
	Value  any
	Scalar bool
}

func readTagValues(decoder *json.Decoder, tagSource string) ([]tagValue, string, string, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, "", "", fmt.Errorf("read terraform state resource %s: %w", tagSource, err)
	}
	if token == nil {
		return nil, nullTagMapReason, "null", nil
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil, malformedTagMapReason, "scalar", nil
	}
	if delim != '{' {
		if err := skipNested(decoder, delim); err != nil {
			return nil, "", "", fmt.Errorf("skip malformed terraform state resource %s: %w", tagSource, err)
		}
		return nil, unsupportedTagMapShapeReason, tagMapShape(delim), nil
	}
	tags := []tagValue{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, "", "", fmt.Errorf("read terraform state %s key: %w", tagSource, err)
		}
		key, ok := token.(string)
		if !ok {
			return nil, "", "", fmt.Errorf("terraform state %s key must be a string", tagSource)
		}
		value, scalar, err := readScalarOrSkip(decoder)
		if err != nil {
			return nil, "", "", fmt.Errorf("decode terraform state %s value %q: %w", tagSource, key, err)
		}
		tags = append(tags, tagValue{Key: key, Value: value, Scalar: scalar})
	}
	if _, err := decoder.Token(); err != nil {
		return nil, "", "", fmt.Errorf("close terraform state resource %s: %w", tagSource, err)
	}
	return tags, "", "", nil
}

func tagMapShape(delim json.Delim) string {
	switch delim {
	case '[':
		return "array"
	case '{':
		return "object"
	default:
		return "composite"
	}
}

func (p *stateParser) emitTagObservations(
	resourceAddress string,
	attributes []attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) error {
	for _, attribute := range attributes {
		if err := p.checkContext(); err != nil {
			return err
		}
		if !attribute.TagMap {
			continue
		}
		if sensitiveAttrs.IsDirectOrRootSensitive(attribute.Key) {
			p.recordRedaction(ReasonKnownSensitiveKey)
			continue
		}
		if attribute.InvalidTagMap {
			if err := p.emitWarning(warningPayload{
				WarningKind: "tag_map_dropped",
				Reason:      attribute.TagMapDropReason,
				Source:      "resources." + resourceAddress + ".attributes." + attribute.Key,
				Details: map[string]any{
					"source_shape": attribute.TagMapSourceShape,
				},
			}); err != nil {
				return err
			}
			continue
		}
		tags := append([]tagValue(nil), attribute.Tags...)
		sort.Slice(tags, func(i, j int) bool {
			return tagKeyHash(tags[i].Key) < tagKeyHash(tags[j].Key)
		})
		for _, tag := range tags {
			if err := p.checkContext(); err != nil {
				return err
			}
			if sensitiveAttrs.IsMapMemberSensitive(attribute.Key, tag.Key) {
				p.recordRedaction(ReasonKnownSensitiveKey)
				continue
			}
			if err := p.emitTagObservation(resourceAddress, attribute.Key, tag); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *stateParser) emitTagObservation(resourceAddress string, tagSource string, tag tagValue) error {
	tagHash := tagKeyHash(tag.Key)
	safeSource := "resources." + resourceAddress + ".attributes." + tagSource + ".key:" + tagHash
	if !tag.Scalar {
		return p.emitWarning(warningPayload{
			WarningKind: "tag_value_dropped",
			Reason:      nonScalarTagValueReason,
			Source:      safeSource + ".value",
		})
	}

	classificationSource := "resources." + resourceAddress + ".attributes." + tagSource + "." + tag.Key
	payload := map[string]any{
		"resource_address": resourceAddress,
		"tag_source":       tagSource,
		"tag_key_hash":     tagHash,
	}
	var redactions []sdk.Redaction
	p.addTagKey(payload, &redactions, tag.Key, classificationSource+".key", safeSource+".key")
	p.addTagValue(payload, &redactions, tag.Value, classificationSource+".value", safeSource+".value")
	if err := mergeContractPayload(payload, func() (map[string]any, error) {
		return factschema.EncodeTerraformStateTagObservation(tfstatev1.TagObservation{
			ResourceAddress: resourceAddress,
			TagKeyHash:      tagHash,
			TagSource:       stringPtr(tagSource),
		})
	}); err != nil {
		return err
	}

	stableKey := "tag_observation:" + resourceAddress + ":" + tagSource + ":" + tagHash
	return p.emitBodyFact(p.buildFact(FactKindStateTagObservation, stableKey, payload, stableKey, redactions))
}

func (p *stateParser) addTagKey(
	payload map[string]any,
	redactions *[]sdk.Redaction,
	tagKey string,
	classificationSource string,
	safeSource string,
) {
	decision := p.options.RedactionRules.Classify(classificationSource, SchemaUnknown, FieldScalar)
	if decision.Action == ActionRedact {
		payload["tag_key"] = redactionMap(RedactScalar(tagKey, decision.Reason, safeSource, p.options.RedactionKey))
		p.recordRedaction(decision.Reason)
		*redactions = append(*redactions, sdk.Redaction{Field: "tag_key", Reason: decision.Reason})
		return
	}
	payload["tag_key"] = tagKey
}

func (p *stateParser) addTagValue(
	payload map[string]any,
	redactions *[]sdk.Redaction,
	tagValue any,
	classificationSource string,
	safeSource string,
) {
	decision := p.options.RedactionRules.Classify(classificationSource, SchemaUnknown, FieldScalar)
	if decision.Action == ActionRedact {
		payload["tag_value"] = redactionMap(RedactScalar(tagValue, decision.Reason, safeSource, p.options.RedactionKey))
		p.recordRedaction(decision.Reason)
		*redactions = append(*redactions, sdk.Redaction{Field: "tag_value", Reason: decision.Reason})
		return
	}
	payload["tag_value"] = tagValue
}

func tagKeyHash(tagKey string) string {
	return identity.StableID("TerraformStateTagKey", map[string]any{
		"tag_key": tagKey,
	})
}
