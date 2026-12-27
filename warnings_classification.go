// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import "strings"

const (
	// SeverityInfo marks accepted or expected guardrail warnings.
	SeverityInfo = "info"
	// SeverityWarning marks non-blocking evidence that may need follow-up.
	SeverityWarning = "warning"
	// SeverityBlocking marks missing evidence that blocks Terraform-state truth.
	SeverityBlocking = "blocking"

	// ActionabilityAcceptedGuardrail marks intentional safe drops.
	ActionabilityAcceptedGuardrail = "accepted_guardrail"
	// ActionabilityProviderSchemaSupport marks missing provider schema work.
	ActionabilityProviderSchemaSupport = "provider_schema_support"
	// ActionabilityBlockingEvidence marks missing source evidence.
	ActionabilityBlockingEvidence = "blocking_evidence"
	// ActionabilityAcceptedNormalization marks harmless source normalization.
	ActionabilityAcceptedNormalization = "accepted_normalization"
	// ActionabilitySourceNormalizationReview marks non-blocking source-shape review.
	ActionabilitySourceNormalizationReview = "source_normalization_review"
	// ActionabilityOperatorActionRequired marks unsupported source posture needing operator action.
	ActionabilityOperatorActionRequired = "operator_action_required"
	// ActionabilityUpgradeStateFormat marks legacy state versions needing format upgrade.
	ActionabilityUpgradeStateFormat = "upgrade_state_format"
)

const (
	// WarningKindProviderSchemaNotCovered marks a Terraform resource type the
	// loaded provider-schema bundle does not carry.
	WarningKindProviderSchemaNotCovered = "provider_schema_not_covered"
	// ReasonProviderNotInSchemaBundle means no resource type from this provider
	// appears in the schema bundle.
	ReasonProviderNotInSchemaBundle = "provider_not_in_schema_bundle"
	// ReasonResourceTypeNotInSchemaBundle means the provider is present in the
	// schema bundle, but the resource type is missing.
	ReasonResourceTypeNotInSchemaBundle = "resource_type_not_in_schema_bundle"
	// WarningKindMissingIdentity marks a Terraform state document whose
	// snapshot identity lacks a non-blank lineage.
	WarningKindMissingIdentity = "state_missing_identity"
	// ReasonMissingLineage means the state document omitted lineage, set it to
	// null, or supplied only whitespace.
	ReasonMissingLineage = "missing_lineage"
	// WarningKindStateMissing marks a configured or graph-planned Terraform
	// state source whose state object could not be found in the backend.
	WarningKindStateMissing = "state_missing"
	// ReasonSourceMissing means the state object was absent from backend
	// discovery or missing at read time.
	ReasonSourceMissing = "source_missing"
	// WarningKindUnsupportedEncryptedState marks an OpenTofu encrypted state document.
	WarningKindUnsupportedEncryptedState = "unsupported_encrypted_state"
	// ReasonEncryptedState means the state document uses OpenTofu client-side state encryption.
	ReasonEncryptedState = "opentofu_state_encryption"
	// WarningKindUnsupportedStateVersion marks a Terraform state document whose
	// state format version is not v4 (e.g. legacy version 3).
	WarningKindUnsupportedStateVersion = "unsupported_state_version"
	// ReasonUnsupportedStateVersion means the state document uses an unsupported state format version.
	ReasonUnsupportedStateVersion = "unsupported_state_version"
)

const (
	reasonApprovedLocalState = "approved_local"
	reasonSourceMissing      = ReasonSourceMissing
	reasonSizeLimit          = "size_limit"
)

// WarningClassification describes the operator-facing severity and next action
// for one Terraform-state warning_kind/reason pair.
type WarningClassification struct {
	Severity      string
	Actionability string
}

// ClassifyWarning maps stable Terraform-state warning_kind/reason pairs to the
// operator-facing severity/actionability contract.
func ClassifyWarning(warningKind string, reason string) (WarningClassification, bool) {
	warningKind = strings.TrimSpace(warningKind)
	reason = strings.TrimSpace(reason)
	switch warningKind {
	case warningKindUnsupportedCompositeAttribute:
		if reason == CompositeCaptureSkipReasonSchemaUnknown {
			return WarningClassification{
				Severity:      SeverityWarning,
				Actionability: ActionabilityProviderSchemaSupport,
			}, true
		}
	case warningKindCompositeAttributeSkipped:
		switch reason {
		case "known_sensitive_key", "unknown_rule_set", "unknown_field_kind":
			return acceptedGuardrailClassification(), true
		case CompositeCaptureSkipReasonWalkerError:
			return WarningClassification{
				Severity:      SeverityWarning,
				Actionability: ActionabilitySourceNormalizationReview,
			}, true
		}
	case WarningKindStateMissing:
		switch reason {
		case reasonSourceMissing, "s3_not_found", "gcs_not_found", "azurerm_not_found", "tfe_not_found", "path_not_found":
			return blockingEvidenceClassification(), true
		}
	case WarningKindUnsupportedEncryptedState:
		if reason == ReasonEncryptedState {
			return WarningClassification{
				Severity:      SeverityWarning,
				Actionability: ActionabilityOperatorActionRequired,
			}, true
		}
	case WarningKindUnsupportedStateVersion:
		if reason == ReasonUnsupportedStateVersion {
			return WarningClassification{
				Severity:      SeverityWarning,
				Actionability: ActionabilityUpgradeStateFormat,
			}, true
		}
	case WarningKindMissingIdentity:
		if reason == ReasonMissingLineage {
			return blockingEvidenceClassification(), true
		}
	case "state_too_large":
		switch reason {
		case reasonSizeLimit, "terraform state exceeded configured size ceiling before snapshot identity could be read":
			return blockingEvidenceClassification(), true
		}
	case "unresolved_backend_expression":
		switch reason {
		case "missing_variable_default",
			"ambiguous_variable_default",
			"missing_local_value",
			"ambiguous_local_value",
			"cyclic_local_value",
			"unsupported_reference",
			"unresolved_interpolation",
			"workspace_interpolation",
			"function_call",
			"workspace_key_prefix",
			"non_exact_value":
			return blockingEvidenceClassification(), true
		}
	case "state_in_vcs":
		switch reason {
		case reasonApprovedLocalState, "terraform state file was discovered in git and explicitly approved for ingestion":
			return acceptedGuardrailClassification(), true
		}
	case "output_value_dropped":
		switch reason {
		case "sensitive_composite_output", "known_sensitive_key":
			return acceptedGuardrailClassification(), true
		}
	case "tag_map_dropped":
		switch reason {
		case "null_tag_map":
			return WarningClassification{
				Severity:      SeverityInfo,
				Actionability: ActionabilityAcceptedNormalization,
			}, true
		case "malformed_tag_map":
			return WarningClassification{
				Severity:      SeverityWarning,
				Actionability: ActionabilitySourceNormalizationReview,
			}, true
		case "unsupported_tag_map_shape":
			return acceptedGuardrailClassification(), true
		}
	case WarningKindProviderSchemaNotCovered:
		if reason == ReasonProviderNotInSchemaBundle || reason == ReasonResourceTypeNotInSchemaBundle {
			return WarningClassification{
				Severity:      SeverityWarning,
				Actionability: ActionabilityProviderSchemaSupport,
			}, true
		}
	case "tag_value_dropped":
		if reason == nonScalarTagValueReason {
			return acceptedGuardrailClassification(), true
		}
	}
	return WarningClassification{}, false
}

func acceptedGuardrailClassification() WarningClassification {
	return WarningClassification{
		Severity:      SeverityInfo,
		Actionability: ActionabilityAcceptedGuardrail,
	}
}

func blockingEvidenceClassification() WarningClassification {
	return WarningClassification{
		Severity:      SeverityBlocking,
		Actionability: ActionabilityBlockingEvidence,
	}
}
