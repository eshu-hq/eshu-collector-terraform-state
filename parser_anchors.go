// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"sort"

	"github.com/eshu-hq/eshu-sdk/factschema/identity"
)

var correlationAnchorFields = map[string]string{
	"account_id": "account_id",
	"arn":        "arn",
	"id":         "id",
	"name":       "name",
	"region":     "region",
}

func (p *stateParser) correlationAnchors(resourceType string, resourceAddress string, attributes []attributeValue) []any {
	anchors := []any{}
	for _, attribute := range attributes {
		if !attribute.Scalar {
			continue
		}
		anchorKind, ok := correlationAnchorFields[attribute.Key]
		if !ok || p.redactsAnchor(resourceType, resourceAddress, attribute.Key) {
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

// redactsAnchor preserves the fail-closed contract: uncovered provider types emit
// no hashed correlation anchors unless their attribute is covered by SchemaResolver.
func (p *stateParser) redactsAnchor(resourceType string, resourceAddress string, attributeKey string) bool {
	source := "resources." + resourceAddress + ".attributes." + attributeKey
	decision := p.options.RedactionRules.Classify(source, p.schemaTrust(resourceType, attributeKey), FieldScalar)
	return decision.Action != ActionPreserve
}

func correlationAnchorHash(anchorKind string, value any) string {
	return identity.StableID("TerraformStateCorrelationAnchor", map[string]any{
		"anchor_kind": anchorKind,
		"value":       value,
	})
}
