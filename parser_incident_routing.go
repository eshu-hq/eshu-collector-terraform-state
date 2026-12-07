// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	incidentv1 "github.com/eshu-hq/eshu-sdk/factschema/incident/v1"
)

const (
	incidentRoutingSourceClassApplied = "applied"
	incidentRoutingSourceKindTFState  = "terraform_state"
)

var pagerDutyAppliedResourceClasses = map[string]string{
	"pagerduty_escalation_policy":    "escalation_policy",
	"pagerduty_event_orchestration":  "event_orchestration",
	"pagerduty_service":              "service",
	"pagerduty_service_integration":  "service_integration",
	"pagerduty_team":                 "team",
	"pagerduty_webhook_subscription": "webhook_subscription",
	"pagerduty_business_service":     "business_service",
	"pagerduty_service_event_rule":   "service_event_rule",
	"pagerduty_service_dependency":   "service_dependency",
	"pagerduty_slack_connection":     "slack_connection",
}

var alertRouteResourceTypes = map[string]string{
	"aws_cloudwatch_event_rule":   "event_rule",
	"aws_cloudwatch_event_target": "event_target",
	"aws_cloudwatch_metric_alarm": "cloudwatch_alarm",
	"aws_dynamodb_table":          "dynamodb_config_table",
	"aws_iam_policy":              "iam_policy",
	"aws_lambda_function":         "lambda_function",
	"aws_sns_topic":               "sns_topic",
	"aws_sns_topic_subscription":  "sns_subscription",
	"aws_ssm_parameter":           "ssm_parameter",
}

func (p *stateParser) emitAppliedIncidentRoutingEvidence(
	resource resourceContext,
	address string,
	attributes []attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) error {
	resourceType := strings.TrimSpace(resource.Type)
	attributeByKey := attributeMap(attributes)
	if _, ok := pagerDutyAppliedResourceClasses[resourceType]; ok {
		return p.emitAppliedPagerDutyResource(resource, address, attributeByKey, sensitiveAttrs)
	}
	if strings.HasPrefix(resourceType, "pagerduty_") {
		return p.emitWarning(warningPayload{
			WarningKind: "unsupported_pagerduty_resource",
			Reason:      "unsupported_pagerduty_resource",
			Source:      "resources." + address,
			Details: map[string]any{
				"resource_type": resourceType,
			},
		})
	}
	if routeType, ok := alertRouteResourceTypes[resourceType]; ok && isPagerDutyAlertRouteCandidate(resource, address, attributeByKey, sensitiveAttrs) {
		return p.emitAppliedAlertRoute(resource, address, routeType, attributeByKey, sensitiveAttrs)
	}
	return nil
}

func (p *stateParser) emitAppliedPagerDutyResource(
	resource resourceContext,
	address string,
	attributes map[string]attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) error {
	resourceType := strings.TrimSpace(resource.Type)
	payload := p.incidentRoutingBasePayload(resource, address)
	payload["resource_class"] = pagerDutyAppliedResourceClasses[resourceType]

	var redactions []sdk.Redaction
	if id, ok := p.nonSensitiveScalarString(attributes, "id", sensitiveAttrs, &redactions); ok {
		payload["provider_object_id"] = id
	}
	if name, ok := p.nonSensitiveScalarString(attributes, "name", sensitiveAttrs, &redactions); ok {
		payload["name_fingerprint"] = incidentRoutingFingerprint(name)
	}
	if escalationPolicy, ok := p.nonSensitiveScalarString(attributes, "escalation_policy", sensitiveAttrs, &redactions); ok {
		payload["escalation_policy_reference"] = escalationPolicy
	}
	if service, ok := p.nonSensitiveScalarString(attributes, "service", sensitiveAttrs, &redactions); ok {
		payload["service_reference"] = service
	}
	if integrationType, ok := p.nonSensitiveScalarString(attributes, "type", sensitiveAttrs, &redactions); ok {
		payload["integration_type"] = integrationType
	} else if integrationType, ok := p.nonSensitiveScalarString(attributes, "integration_type", sensitiveAttrs, &redactions); ok {
		payload["integration_type"] = integrationType
	}
	if alertCreation, ok := p.nonSensitiveScalarString(attributes, "alert_creation", sensitiveAttrs, &redactions); ok {
		payload["alert_creation"] = alertCreation
	}
	if deliveryMethod, ok := p.nonSensitiveScalarString(attributes, "delivery_method", sensitiveAttrs, &redactions); ok {
		payload["delivery_method"] = deliveryMethod
	}
	if objectID, ok := p.nonSensitiveScalarString(attributes, "webhook_object_id", sensitiveAttrs, &redactions); ok {
		payload["webhook_object_reference"] = objectID
	}
	if objectType, ok := p.nonSensitiveScalarString(attributes, "object_type", sensitiveAttrs, &redactions); ok {
		payload["webhook_object_type"] = objectType
	}
	redactions = append(redactions, p.recordPagerDutyRedactedPresence(
		payload,
		attributes,
		"config",
		"email",
		"html_url",
		"integration_key",
		"private_url",
		"routing_key",
		"secret",
		"url",
		"webhook_secret",
	)...)
	if len(redactions) > 0 || sensitiveAttrs.allSensitive {
		payload["redaction_state"] = "redacted"
	}
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeIncidentRoutingAppliedPagerDutyResource(incidentv1.AppliedPagerDutyResource{
			SourceClass:               incidentRoutingSourceClassApplied,
			SourceKind:                incidentRoutingSourceKindTFState,
			Outcome:                   "applied",
			ResourceClass:             pagerDutyAppliedResourceClasses[resourceType],
			TerraformStateAddress:     address,
			ResourceType:              strings.TrimSpace(resource.Type),
			ResourceName:              strings.TrimSpace(resource.Name),
			ModuleAddress:             normalizeModuleAddress(resource.Module),
			ProviderAddress:           strings.TrimSpace(resource.Provider),
			ScopeID:                   p.options.Claim.Scope.ID,
			StateGenerationID:         p.options.Claim.GenerationID,
			StateLineage:              p.snapshot.Lineage,
			StateSerial:               int64Ptr(p.snapshot.Serial),
			BackendKind:               normalizedBackendKind(p.options.Source.BackendKind),
			LocatorHash:               ScopeLocatorHash(p.options.Source.BackendKind, p.options.Source.Locator),
			DeclaredMatchState:        "not_compared",
			RedactionState:            payloadString(payload, "redaction_state"),
			ProviderObjectID:          optionalStringPtrFromPayload(payload, "provider_object_id"),
			NameFingerprint:           optionalStringPtrFromPayload(payload, "name_fingerprint"),
			EscalationPolicyReference: optionalStringPtrFromPayload(payload, "escalation_policy_reference"),
			ServiceReference:          optionalStringPtrFromPayload(payload, "service_reference"),
			IntegrationType:           optionalStringPtrFromPayload(payload, "integration_type"),
			AlertCreation:             optionalStringPtrFromPayload(payload, "alert_creation"),
			DeliveryMethod:            optionalStringPtrFromPayload(payload, "delivery_method"),
			WebhookObjectReference:    optionalStringPtrFromPayload(payload, "webhook_object_reference"),
			WebhookObjectType:         optionalStringPtrFromPayload(payload, "webhook_object_type"),
			RedactedAttributes:        optionalStringPtrFromPayload(payload, "redacted_attributes"),
			ConfigRedacted:            optionalBoolPtrFromPayload(payload, "config_redacted"),
			EmailRedacted:             optionalBoolPtrFromPayload(payload, "email_redacted"),
			HTMLURLRedacted:           optionalBoolPtrFromPayload(payload, "html_url_redacted"),
			IntegrationKeyRedacted:    optionalBoolPtrFromPayload(payload, "integration_key_redacted"),
			PrivateURLRedacted:        optionalBoolPtrFromPayload(payload, "private_url_redacted"),
			RoutingKeyRedacted:        optionalBoolPtrFromPayload(payload, "routing_key_redacted"),
			URLRedacted:               optionalBoolPtrFromPayload(payload, "url_redacted"),
		})
	})

	stableKey := "applied_pagerduty_resource:" + address
	return p.emitBodyFact(p.buildFact(FactKindIncidentAppliedPagerDutyResource, stableKey, payload, address, redactions))
}

func (p *stateParser) emitAppliedAlertRoute(
	resource resourceContext,
	address string,
	routeType string,
	attributes map[string]attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) error {
	payload := p.incidentRoutingBasePayload(resource, address)
	payload["route_type"] = routeType
	var redactions []sdk.Redaction
	if arn, ok := p.nonSensitiveScalarString(attributes, "arn", sensitiveAttrs, &redactions); ok && strings.HasPrefix(arn, "arn:") {
		payload["aws_arn"] = arn
	}
	for _, key := range []string{"name", "function_name", "target_id", "rule"} {
		if value, ok := p.nonSensitiveScalarString(attributes, key, sensitiveAttrs, &redactions); ok {
			payload[key+"_fingerprint"] = incidentRoutingFingerprint(value)
		}
	}
	if endpoint, ok := scalarString(attributes["endpoint"]); ok {
		payload["endpoint_redacted"] = true
		if !sensitiveAttrs.IsSensitive("endpoint") {
			payload["target_reference_kind"] = "pagerduty_endpoint_redacted"
			payload["target_reference_fingerprint"] = incidentRoutingFingerprint(endpoint)
		}
		p.recordRedaction(ReasonKnownSensitiveKey)
		redactions = append(redactions, sdk.Redaction{Field: "attributes.endpoint", Reason: ReasonKnownSensitiveKey})
	}
	if value, ok := scalarString(attributes["value"]); ok {
		payload["value_redacted"] = true
		p.recordRedaction(ReasonKnownSensitiveKey)
		redactions = append(redactions, sdk.Redaction{Field: "attributes.value", Reason: ReasonKnownSensitiveKey})
		if !sensitiveAttrs.IsSensitive("value") && containsPagerDuty(value) {
			payload["target_reference_kind"] = "pagerduty_reference_redacted"
			payload["target_reference_fingerprint"] = incidentRoutingFingerprint(value)
		}
	}
	if _, ok := attributes["policy"]; ok {
		payload["policy_redacted"] = true
		p.recordRedaction(ReasonKnownSensitiveKey)
		redactions = append(redactions, sdk.Redaction{Field: "attributes.policy", Reason: ReasonKnownSensitiveKey})
	}
	setRoutingRedactionState(payload, len(redactions) > 0 || sensitiveAttrs.allSensitive)
	mergeContractPayloadNoError(payload, func() (map[string]any, error) {
		return factschema.EncodeIncidentRoutingAppliedAlertRoute(incidentv1.AppliedAlertRoute{
			SourceClass:                incidentRoutingSourceClassApplied,
			SourceKind:                 incidentRoutingSourceKindTFState,
			Outcome:                    "applied",
			TerraformStateAddress:      address,
			ResourceType:               strings.TrimSpace(resource.Type),
			ResourceName:               strings.TrimSpace(resource.Name),
			ModuleAddress:              normalizeModuleAddress(resource.Module),
			ProviderAddress:            strings.TrimSpace(resource.Provider),
			ScopeID:                    p.options.Claim.Scope.ID,
			StateGenerationID:          p.options.Claim.GenerationID,
			StateLineage:               p.snapshot.Lineage,
			StateSerial:                int64Ptr(p.snapshot.Serial),
			BackendKind:                normalizedBackendKind(p.options.Source.BackendKind),
			LocatorHash:                ScopeLocatorHash(p.options.Source.BackendKind, p.options.Source.Locator),
			DeclaredMatchState:         "not_compared",
			RedactionState:             payloadString(payload, "redaction_state"),
			RouteType:                  routeType,
			AWSARN:                     optionalStringPtrFromPayload(payload, "aws_arn"),
			TargetReferenceKind:        optionalStringPtrFromPayload(payload, "target_reference_kind"),
			TargetReferenceFingerprint: optionalStringPtrFromPayload(payload, "target_reference_fingerprint"),
			NameFingerprint:            optionalStringPtrFromPayload(payload, "name_fingerprint"),
			FunctionNameFingerprint:    optionalStringPtrFromPayload(payload, "function_name_fingerprint"),
			TargetIDFingerprint:        optionalStringPtrFromPayload(payload, "target_id_fingerprint"),
			RuleFingerprint:            optionalStringPtrFromPayload(payload, "rule_fingerprint"),
			EndpointRedacted:           optionalBoolPtrFromPayload(payload, "endpoint_redacted"),
			ValueRedacted:              optionalBoolPtrFromPayload(payload, "value_redacted"),
			PolicyRedacted:             optionalBoolPtrFromPayload(payload, "policy_redacted"),
		})
	})

	stableKey := "applied_alert_route:" + address
	return p.emitBodyFact(p.buildFact(FactKindIncidentAppliedAlertRoute, stableKey, payload, address, redactions))
}

func (p *stateParser) incidentRoutingBasePayload(resource resourceContext, address string) map[string]any {
	return map[string]any{
		"source_class":            incidentRoutingSourceClassApplied,
		"source_kind":             incidentRoutingSourceKindTFState,
		"outcome":                 "applied",
		"terraform_state_address": address,
		"resource_type":           strings.TrimSpace(resource.Type),
		"resource_name":           strings.TrimSpace(resource.Name),
		"module_address":          normalizeModuleAddress(resource.Module),
		"provider_address":        strings.TrimSpace(resource.Provider),
		"scope_id":                p.options.Claim.Scope.ID,
		"state_generation_id":     p.options.Claim.GenerationID,
		"state_lineage":           p.snapshot.Lineage,
		"state_serial":            p.snapshot.Serial,
		"backend_kind":            normalizedBackendKind(p.options.Source.BackendKind),
		"locator_hash":            ScopeLocatorHash(p.options.Source.BackendKind, p.options.Source.Locator),
		"declared_match_state":    "not_compared",
		"redaction_state":         "none",
	}
}

func (p *stateParser) recordPagerDutyRedactedPresence(
	payload map[string]any,
	attributes map[string]attributeValue,
	keys ...string,
) []sdk.Redaction {
	redacted := make([]string, 0, len(keys))
	var redactions []sdk.Redaction
	for _, key := range keys {
		if _, ok := attributes[key]; !ok {
			continue
		}
		redacted = append(redacted, key)
		p.recordRedaction(ReasonKnownSensitiveKey)
		redactions = append(redactions, sdk.Redaction{
			Field:  "attributes." + key,
			Reason: ReasonKnownSensitiveKey,
		})
		// SDK payload validation rejects keys matching sensitiveQueryPattern
		// ("secret_redacted", "webhook_secret_redacted"), so omit those two keys.
		flagKey := key + "_redacted"
		if !sdk.IsSensitiveKeyName(flagKey) {
			payload[flagKey] = true
		}
	}
	if len(redacted) > 0 {
		payload["redacted_attributes"] = strings.Join(redacted, ",")
		payload["redaction_state"] = "redacted"
	}
	return redactions
}

func attributeMap(attributes []attributeValue) map[string]attributeValue {
	byKey := make(map[string]attributeValue, len(attributes))
	for _, attribute := range attributes {
		byKey[attribute.Key] = attribute
	}
	return byKey
}

func (p *stateParser) nonSensitiveScalarString(
	attributes map[string]attributeValue,
	key string,
	sensitiveAttrs sensitiveAttributeSet,
	redactions *[]sdk.Redaction,
) (string, bool) {
	attr, present := attributes[key]
	if !present {
		return "", false
	}
	if sensitiveAttrs.IsSensitive(key) {
		p.recordRedaction(ReasonKnownSensitiveKey)
		*redactions = append(*redactions, sdk.Redaction{
			Field:  "attributes." + key,
			Reason: ReasonKnownSensitiveKey,
		})
		return "", false
	}
	return scalarString(attr)
}

func scalarString(attribute attributeValue) (string, bool) {
	if !attribute.Scalar {
		return "", false
	}
	switch typed := attribute.Value.(type) {
	case string:
		typed = strings.TrimSpace(typed)
		if typed == "" {
			return "", false
		}
		return typed, true
	case json.Number:
		return typed.String(), typed.String() != ""
	case bool:
		if typed {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}

func setRoutingRedactionState(payload map[string]any, redacted bool) {
	if redacted {
		payload["redaction_state"] = "redacted"
		return
	}
	for _, key := range []string{"endpoint_redacted", "value_redacted", "policy_redacted"} {
		if payload[key] == true {
			payload["redaction_state"] = "redacted"
			return
		}
	}
	payload["redaction_state"] = "none"
}

func isPagerDutyAlertRouteCandidate(
	resource resourceContext,
	address string,
	attributes map[string]attributeValue,
	sensitiveAttrs sensitiveAttributeSet,
) bool {
	for _, value := range []string{address, resource.Module, resource.Name} {
		if containsPagerDuty(value) {
			return true
		}
	}
	for _, key := range []string{"arn", "name", "function_name", "target_id", "rule", "endpoint", "value"} {
		if sensitiveAttrs.IsSensitive(key) {
			continue
		}
		if value, ok := scalarString(attributes[key]); ok && containsPagerDuty(value) {
			return true
		}
	}
	return false
}

func containsPagerDuty(value string) bool {
	return strings.Contains(strings.ToLower(value), "pagerduty")
}

func incidentRoutingFingerprint(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.ToLower(value)))
	return hex.EncodeToString(sum[:])[:16]
}
