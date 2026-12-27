// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"sort"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema/identity"
)

var correlationAnchorFields = map[string]string{
	"account_id": "account_id",
	"arn":        "arn",
	"id":         "id",
	"name":       "name",
	"region":     "region",
}

func (p *stateParser) correlationAnchors(
	providerSource string,
	resourceType string,
	resourceAddress string,
	attributes []attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) []any {
	if isSecretBearingResourceType(resourceType) || sensitiveAttrs.allSensitive {
		return nil
	}
	anchors := []any{}
	for _, attribute := range attributes {
		if !attribute.Scalar || !isNonEmptyAnchorValue(attribute.Value) {
			continue
		}
		anchorKind, ok := correlationAnchorFields[attribute.Key]
		if !ok || p.redactsAnchor(providerSource, resourceType, resourceAddress, attribute.Key, sensitiveAttrs) {
			continue
		}
		anchors = append(anchors, map[string]any{
			"anchor_kind": anchorKind,
			"value_hash":  correlationAnchorHash(anchorKind, attribute.Value),
		})
	}
	sort.Slice(anchors, func(i, j int) bool {
		left := anchors[i].(map[string]any)
		right := anchors[j].(map[string]any)
		return left["anchor_kind"].(string) < right["anchor_kind"].(string)
	})
	return anchors
}

// redactsAnchor preserves the fail-closed contract: secret-bearing resource
// types, state-marked sensitive_attributes, schema-marked sensitive attributes,
// and rule-redacted keys never emit hashed correlation anchors, while preserved
// allowlisted and identity-join anchor keys (arn, id, name, plus schema-covered
// account_id and region) emit anchors consistently with attribute classification.
func (p *stateParser) redactsAnchor(
	providerSource string,
	resourceType string,
	resourceAddress string,
	attributeKey string,
	sensitiveAttrs sensitiveAttributeSet,
) bool {
	if isSecretBearingResourceType(resourceType) ||
		sensitiveAttrs.IsSensitive(attributeKey) ||
		p.isAlwaysSensitiveStateAttributeForProvider(providerSource, resourceType, attributeKey) ||
		sdk.IsSensitiveKeyName(attributeKey) {
		return true
	}
	source := "resources." + resourceAddress + ".attributes." + attributeKey
	trust := p.classificationSchemaTrustForProvider(providerSource, resourceType, attributeKey, true, true)
	decision := p.options.RedactionRules.Classify(source, trust, FieldScalar)
	return decision.Action != ActionPreserve
}

func isSecretBearingResourceType(resourceType string) bool {
	trimmed := strings.TrimPrefix(strings.TrimSpace(resourceType), "data.")
	if trimmed == "" {
		return false
	}
	if sdk.IsSensitiveKeyName(trimmed) {
		return true
	}
	lower := strings.ToLower(trimmed)
	return strings.Contains(lower, "private_key") || strings.Contains(lower, "ciphertext")
}

func isNonEmptyAnchorValue(value any) bool {
	if value == nil {
		return false
	}
	if s, ok := value.(string); ok {
		return strings.TrimSpace(s) != ""
	}
	return true
}

func correlationAnchorHash(anchorKind string, value any) string {
	return identity.StableID("TerraformStateCorrelationAnchor", map[string]any{
		"anchor_kind": anchorKind,
		"value":       value,
	})
}
